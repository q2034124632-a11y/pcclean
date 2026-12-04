"""隔离区清理器。

和市面工具最大的区别：删除 = 移动到隔离区，不是永久删除。
文件在隔离区保留 7 天，随时可一键还原；只有用户主动"彻底清除"才真正删除。
"""
from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Sequence

from . import guard, paths, winutil
from .scanner import Item


def _size_of_safe(path: str) -> int:
    try:
        return _size_of(path)
    except OSError:
        return 0


@dataclass
class MoveOutcome:
    batch_id: str = ""
    moved: int = 0
    failed: int = 0
    freed: int = 0
    pending_reboot: int = 0
    errors: List[tuple[str, str]] = field(default_factory=list)
    pending: List[tuple[str, int]] = field(default_factory=list)


def default_root() -> str:
    """隔离区默认位置：优先用户指定的目录，否则挑剩余空间最多的固定盘。

    为什么要挑空间最多的盘：隔离区里存的是"还没彻底删"的文件，它真的占空间；
    放在快满的 C 盘上，清不了多少还会让系统更紧。（PCCLEAN_HOME 存在时仍走数据目录，便于测试与工控。）
    """
    try:
        return paths.quarantine_dir()
    except OSError:
        return os.path.join(os.getcwd(), "PCCleanData", "quarantine")


def _human(n: int) -> str:
    size = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0:
            return ("%d %s" % (size, unit)) if unit == "B" else ("%.1f %s" % (size, unit))
        size /= 1024.0
    return "%.1f PB" % size


def _cross_drive(src: str, dst: str) -> bool:
    """源与隔离区是否不在一块盘（跨盘 move 会退化成复制+删除）。"""
    try:
        return os.path.splitdrive(os.path.abspath(src))[0].lower() != os.path.splitdrive(
            os.path.abspath(dst)
        )[0].lower()
    except (OSError, ValueError):
        return False


def _free_space(path: str):
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


class Quarantine:
    def __init__(self, root: str | None = None) -> None:
        self.root = root or default_root()
        os.makedirs(self.root, exist_ok=True)

    # ---------- 批次 ----------
    def create_batch(self) -> str:
        batch_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        batch_dir = os.path.join(self.root, batch_id)
        os.makedirs(os.path.join(batch_dir, "files"), exist_ok=True)
        self._write_manifest(
            batch_id,
            {
                "id": batch_id,
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "entries": [],
            },
        )
        return batch_id

    def _batch_dir(self, batch_id: str) -> str:
        return os.path.join(self.root, batch_id)

    def _manifest_path(self, batch_id: str) -> str:
        return os.path.join(self._batch_dir(batch_id), "manifest.json")

    def _write_manifest(self, batch_id: str, data: dict) -> None:
        path = self._manifest_path(batch_id)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

    def read_manifest(self, batch_id: str) -> dict:
        with open(self._manifest_path(batch_id), "r", encoding="utf-8") as fh:
            return json.load(fh)

    # ---------- 移入隔离区 ----------
    def quarantine(
        self,
        items: Sequence[Item],
        batch_id: str | None = None,
        progress: Callable[[int, int, str], None] | None = None,
        cancel=None,
        record: dict | None = None,
    ) -> MoveOutcome:
        batch_id = batch_id or self.create_batch()
        outcome = MoveOutcome(batch_id=batch_id)
        # record 只是附加说明，不能当整份 manifest 用（否则 entries 就丢了）
        data = self.read_manifest(batch_id)
        if record:
            data.update(record)
        files_dir = os.path.join(self._batch_dir(batch_id), "files")
        total = len(items)
        # 清单按时间节流刷盘：进程被杀时最多丢掉最后 0.5 秒的记录，
        # 而不是原来"每 20 项一批"可能丢 19 个已经搬走的文件。
        last_flush = time.time()
        dirty = False

        for index, item in enumerate(items, start=1):
            if cancel is not None and cancel.is_set():
                break
            if progress:
                progress(index, total, item.path)

            seq = len(data["entries"]) + 1
            base_name = os.path.basename(item.path.rstrip("\\/")) or "item"
            name = f"{seq:04d}_{_safe_name(base_name)}"
            stored_abs = os.path.join(files_dir, name)
            if os.path.exists(stored_abs):
                stored_abs = os.path.join(files_dir, f"{seq:04d}_{uuid.uuid4().hex[:4]}_{name}")
            stored_rel = os.path.relpath(stored_abs, self._batch_dir(batch_id))

            ok, reason = (True, "")
            if item.base:
                ok, reason = guard.validate_target(item.path, item.base)
            # 扫描阶段已逐项校验，这里是第二道闸：配置或数据被篡改时兜底。
            if not ok:
                outcome.failed += 1
                outcome.errors.append((item.path, reason))
                continue

            try:
                size = _size_of(item.path)
                # 跨盘搬移 = 复制一份到隔离区再删原文件：慢，而且真占隔离区所在盘的空间。
                # 空间不够时宁可不搬，也不要写到一半把盘塞满。
                if _cross_drive(item.path, stored_abs):
                    free = _free_space(os.path.dirname(stored_abs))
                    if free is not None and size > free * 0.95:
                        outcome.failed += 1
                        outcome.errors.append(
                            (
                                item.path,
                                "隔离区所在盘空间不足（需要 %s，只剩 %s），未搬移："
                                "先清空隔离区，或把隔离区放到同一块盘再试"
                                % (_human(size), _human(free)),
                            )
                        )
                        continue
                os.makedirs(os.path.dirname(stored_abs), exist_ok=True)
                shutil.move(item.path, stored_abs)
                outcome.moved += 1
                outcome.freed += size
                data["entries"].append(
                    {
                        "seq": seq,
                        "original": item.path,
                        "stored": stored_rel,
                        "size": size,
                        "is_dir": bool(item.is_dir),
                        "rule_id": item.rule_id,
                        "status": "moved",
                        "moved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )
                dirty = True
            except (PermissionError, OSError) as exc:
                scheduled = False
                if winutil.is_admin() and os.path.isfile(item.path):
                    scheduled = winutil.delete_on_reboot(item.path)
                if scheduled:
                    outcome.pending_reboot += 1
                    outcome.pending.append((item.path, _size_of_safe(item.path)))
                    # 记进 manifest：重启后要能在界面上看到"这几项还没走"
                    data["entries"].append(
                        {
                            "seq": seq,
                            "original": item.path,
                            "stored": "",
                            "size": outcome.pending[-1][1],
                            "is_dir": bool(item.is_dir),
                            "rule_id": item.rule_id,
                            "status": "pending_reboot",
                            "moved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "note": "文件被占用，已排进重启删除队列",
                        }
                    )
                    dirty = True
                else:
                    outcome.failed += 1
                    outcome.errors.append((item.path, str(exc)))
            now = time.time()
            if dirty and (now - last_flush >= 0.5 or index == total):
                self._write_manifest(batch_id, data)
                last_flush = now
                dirty = False
        self._write_manifest(batch_id, data)
        return outcome

    # ---------- 还原 ----------
    def batch_exists(self, batch_id: str) -> bool:
        return os.path.isfile(self._manifest_path(batch_id))

    def restore(self, batch_id: str) -> tuple[int, int, List[tuple[str, str]]]:
        data = self.read_manifest(batch_id)
        batch_dir = self._batch_dir(batch_id)
        ok_count = 0
        errors: List[tuple[str, str]] = []

        for entry in reversed(data["entries"]):
            if entry.get("status") != "moved":
                continue
            stored = os.path.join(batch_dir, entry["stored"])
            original = entry["original"]
            if not os.path.exists(stored):
                errors.append((original, "隔离区中的副本已不存在"))
                continue
            try:
                target = _unique_path(original)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.move(stored, target)
                entry["status"] = "restored"
                entry["restored_to"] = target
                ok_count += 1
            except OSError as exc:
                errors.append((original, str(exc)))

        self._write_manifest(batch_id, data)
        return ok_count, len(errors), errors

    # ---------- 彻底清除 ----------
    def purge(self, batch_id: str) -> bool:
        try:
            shutil.rmtree(self._batch_dir(batch_id))
            return True
        except OSError:
            return False

    def purge_old(self, days: int = 7) -> int:
        removed = 0
        cutoff = time.time() - days * 86400
        for batch in self.list_batches():
            try:
                created = os.path.getmtime(self._batch_dir(batch["id"]))
            except OSError:
                continue
            if created < cutoff:
                if self.purge(batch["id"]):
                    removed += 1
        return removed

    def total_size(self) -> int:
        """隔离区里还占着的空间。

        这些文件只是从原目录搬到了隔离区，如果隔离区和原始文件在同一块盘上
        （默认就在 C 盘），磁盘可用空间并不会因此增加；只有彻底删除才会真正释放。
        """
        total = 0
        for batch in self.list_batches():
            try:
                total += int(batch.get("size") or 0)
            except (TypeError, ValueError):
                continue
        return total

    def purge_all(self) -> tuple[int, int]:
        """彻底删除所有批次，返回 (成功批次数, 失败批次数)。"""
        ok = fail = 0
        for batch in self.list_batches():
            if self.purge(batch["id"]):
                ok += 1
            else:
                fail += 1
        return ok, fail

    def pending_reboot_entries(self) -> List[dict]:
        """还没被重启清掉的文件。

        这些项在重启前一直占着盘，却又不在"可清理"列表里——不单独显示，用户会以为
        "明明清了却没删掉"。这里顺手把重启后已消失的条目状态改成 gone_after_reboot，
        避免下次启动还挂在界面上。
        """
        out: List[dict] = []
        for batch in self.list_batches():
            batch_id = batch["id"]
            try:
                data = self.read_manifest(batch_id)
            except (OSError, ValueError):
                continue
            changed = False
            for entry in data.get("entries", []):
                if entry.get("status") != "pending_reboot":
                    continue
                path = entry.get("original", "")
                if not path or not os.path.exists(path):
                    entry["status"] = "gone_after_reboot"
                    changed = True
                    continue
                out.append(
                    {
                        "path": path,
                        "size": int(entry.get("size") or 0),
                        "batch_id": batch_id,
                        "rule_id": entry.get("rule_id", ""),
                        "at": entry.get("moved_at", ""),
                    }
                )
            if changed:
                try:
                    self._write_manifest(batch_id, data)
                except OSError:
                    pass
        return out

    def list_batches(self) -> List[dict]:
        out = []
        try:
            names = sorted(os.listdir(self.root), reverse=True)
        except OSError:
            return out
        for name in names:
            manifest = os.path.join(self.root, name, "manifest.json")
            if not os.path.isfile(manifest):
                continue
            try:
                with open(manifest, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            entries = data.get("entries", [])
            # 只有还躺在隔离区里的文件才占空间：还原过的（status=restored）不能再算，
            # 否则界面会一直显示"隔离区占 3.5GB"，用户清空后才发现里面早空了。
            live = [e for e in entries if e.get("status") in ("moved", "pending_reboot")]
            out.append(
                {
                    "id": data.get("id", name),
                    "created_at": data.get("created_at", ""),
                    "count": len(entries),
                    "size": sum(int(e.get("size") or 0) for e in live),
                    "restorable": sum(1 for e in entries if e.get("status") == "moved"),
                }
            )
        return out


def _size_of(path: str) -> int:
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def _safe_name(name: str) -> str:
    bad = '<>:"/\\|?*'
    cleaned = "".join("_" if ch in bad else ch for ch in name).strip(" .")
    return cleaned[:80] or "item"


def _unique_path(path: str) -> str:
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    for i in range(1, 1000):
        candidate = f"{stem} (还原{i}){ext}"
        if not os.path.exists(candidate):
            return candidate
    return f"{stem} (还原){ext}"
