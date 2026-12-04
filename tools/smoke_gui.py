"""GUI 冒烟：构造广告窗口、跑一次真实扫描、检查表格渲染与详情联动，不依赖人工点击。"""
from __future__ import annotations

import sys
import tkinter as tk
import unittest.mock as mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from core import adware  # noqa: E402


def label_texts(widget) -> list:
    """递归收集 ttk.Label 的文本。"""
    import tkinter.ttk as _ttk

    out = []
    for child in widget.winfo_children():
        try:
            if isinstance(child, _ttk.Label):
                out.append(str(child.cget("text")))
        except Exception:  # noqa: BLE001 - 冒烟脚本，读不到就跳过
            pass
        out.extend(label_texts(child))
    return out


def main() -> int:
    root = tk.Tk()
    root.withdraw()
    win = app_mod.AdwareWindow(root)
    win.withdraw()

    # 让 after(150) 的自动扫描跑完
    for _ in range(80):
        win.update()
        if win.status.cget("text") and "正在检查" not in win.status.cget("text"):
            break
        win.update_idletasks()
        root.after(50)
    win.update()

    rows = win.tree.get_children()
    findings = adware.scan_all()
    print(f"扫描结果 {len(findings)} 项，表格行 {len(rows)} 行")
    assert len(rows) == len(findings), "表格行数应等于结果数"

    # 弹窗诊断：按钮在、能出结论、能打开软件设置（不真的去抓前台窗口）
    from core import popup  # noqa: E402
    import os as _os  # noqa: E402

    assert "诊断弹窗" in win.popup_btn.cget("text"), "广告页应有「诊断弹窗」按钮"
    assert "打开它的设置" in win.open_app_btn.cget("text"), "应有「打开它的设置」按钮"
    assert str(win.open_app_btn.cget("state")) == "disabled", "没诊断前不该能打开软件"
    fake = popup.Window(1, "今日推荐", "Chrome_WidgetWin_1", 4321, "ad.exe", r"D:\Apps\ad\ad.exe")
    text_miss = popup.describe(fake, [])
    text_hit = popup.describe(fake, [adware.Finding(
        kind="startup", severity="high", title="广告助手",
        location=r"HKCU\...\Run", detail=r"命令：D:\Apps\ad\ad.exe --silent",
        suggestion="", fix_kind="delete_run_value",
        payload={"name": "广告助手"}, checked=False,
    )])
    assert "为什么我们不能替你关掉" in text_miss and "你自己去哪儿关" in text_miss, "要说清为什么关不了、去哪儿关"
    assert "启动项管理" in text_hit, "找到来源时要给处理路径"

    # 真正走一次 on_popup_diag（把「前台窗口」换成可预测的假窗口）
    real_fg = popup.foreground_window
    try:
        note = popup.Window(9, "无标题 - 记事本", "Notepad", 111, "Notepad.exe",
                            _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe"))
        popup.foreground_window = lambda: note
        win.on_popup_diag(0)
        win.update()
        detail_text = win.detail.get("1.0", "end")
        assert "为什么我们不能替你关掉" in detail_text, "诊断结果要说明为什么关不了"
        assert "你自己去哪儿关" in detail_text, "诊断结果要告诉用户去哪儿关"
        assert str(win.open_app_btn.cget("state")) == "normal", "认得出主程序时，「打开它的设置」应可用"
        popup.foreground_window = lambda: popup.Window(10, "x", "y", 2, "ghost.exe", r"D:\nope\ghost.exe")
        win.on_popup_diag(0, True)
        win.update()
        assert str(win.open_app_btn.cget("state")) == "disabled", "路径不存在时不该给「打开它的设置」"
        # 抓到自己（用户没在倒计时里切窗口）时必须认出来，不能把本工具再拉起来一个
        me = popup.Window(11, "广告弹窗检查 —— PCClean", "TkChild", _os.getpid(),
                          _os.path.basename(_os.sys.executable), _os.sys.executable)
        popup.foreground_window = lambda: me
        win.on_popup_diag(0, True)
        win.update()
        assert "本工具自己" in win.detail.get("1.0", "end"), "抓到自己要说清楚"
        assert str(win.open_app_btn.cget("state")) == "disabled", "抓到自己时不能给打开按钮"
    finally:
        popup.foreground_window = real_fg
    print("弹窗诊断：按钮在，能找到/找不到来源都能给出结论，抓到自己也不会再拉一个")

    # 手动选窗口 + 网页通知（toast）识别
    assert "手动选窗口" in win.picker_btn.cget("text"), "应有「手动选窗口」按钮"
    picked = {}
    cands = popup.list_candidate_windows()[:6]
    picker = app_mod.WindowPickerDialog(win, cands, lambda w: picked.setdefault("w", w))
    picker.update()
    pick_rows = picker.tree.get_children()
    print(f"手动选窗口：候选 {len(cands)} 个，列表 {len(pick_rows)} 行")
    assert len(pick_rows) == len(cands), "选择框行数应等于候选数"
    if pick_rows:
        picker.tree.selection_set(pick_rows[0])
        picker.on_confirm()
        assert picked.get("w") is not None, "选中后应回调"
    toast = popup.Window(12, "", "Windows.UI.Core.CoreWindow", 4242,
                         "ShellExperienceHost.exe", r"C:\Windows\System32\ShellExperienceHost.exe")
    win._render_diagnosis(toast, [])
    win.update()
    toast_text = win.detail.get("1.0", "end")
    assert "Windows 通知" in toast_text and "edge://settings" in toast_text, "网页通知要说清并给浏览器设置路径"
    assert str(win.open_app_btn.cget("state")) == "disabled", "网页通知不该给「打开它的设置」"
    print("网页通知：识别为 toast，给出浏览器通知设置路径")

    # 网页通知设置页：按钮 + 对话框（列出白名单、提供打开设置页的入口）
    assert "网页通知设置" in win.notice_btn.cget("text"), "应有「网页通知设置」按钮"
    dlg = app_mod.NotifySettingsDialog(win)
    dlg.update()
    settings_rows = dlg.tree.get_children()
    summary_text = dlg.summary.cget("text")
    print(f"网页通知设置：白名单 {len(settings_rows)} 行；{summary_text}")
    assert summary_text, "汇总不该为空"
    labels = []
    def _walk(widget):
        for child in widget.winfo_children():
            try:
                if child.winfo_class() == "TButton":
                    labels.append(child.cget("text"))
            except Exception:
                pass
            _walk(child)
    _walk(dlg)
    assert any("通知设置" in text for text in labels), "对话框里应有打开通知设置页的按钮"
    dlg.destroy()

    for iid in rows:
        values = win.tree.item(iid, "values")
        print("  行:", values)
        win.tree.selection_set(iid)
        win.update()
        detail = win.detail.get("1.0", "end").strip()
        assert values[3], "标题不能为空"
        assert detail, f"{iid} 的详情面板为空"

    # 只读项不可勾选：模拟点击第 1 列不应改变状态
    readonly = [f for f in win.findings if f.fix_kind == "none"]
    if readonly:
        before = len(win.findings)
        win._toggle(readonly[0].id)
        assert len(win.findings) == before
        assert win.fix_btn.instate(["disabled"]), "没有可修复项时修复按钮应禁用"
        print(f"只读项 {len(readonly)} 条，勾选被正确忽略")

    win.destroy()

    # ---- 软件管理窗口 ----
    soft = app_mod.SoftwareWindow(root)
    soft.withdraw()
    assert any("这是做什么的" in t for t in label_texts(soft)), "软件管理页缺「这是做什么的」说明"
    soft.withdraw()
    for _ in range(120):
        soft.update()
        if soft.tree.get_children():
            break
        root.after(50)
    soft.update()
    rows = soft.tree.get_children()
    print(f"软件清单 {len(soft.apps)} 项，表格行 {len(rows)} 行")
    assert len(rows) == len(soft.apps), "软件表格行数应等于清单数"
    assert len(rows) > 0, "本机至少应能读到一款软件"

    for iid in rows[:5]:
        soft.tree.selection_set(iid)
        soft.update()
        detail = soft.detail.get("1.0", "end").strip()
        values = soft.tree.item(iid, "values")
        name = soft.tree.item(iid, "text")
        print("  行:", name, "|", values[4])
        assert name, "软件名不能为空"
        assert detail and "卸载命令" in detail, f"{iid} 的详情面板不完整"

    # 图标：后台线程取完之前不算失败，最多等 6 秒
    import time
    for _ in range(200):
        soft.update()
        if len(soft.icons) >= 3:
            break
        time.sleep(0.02)
    with_icon = sum(1 for iid in rows if soft.tree.item(iid, "image"))
    print(f"图标：{with_icon}/{len(rows)} 行显示了图标")
    assert with_icon > 0, "至少应有一款软件能取到图标"

    # 选中一款可卸载的软件后，卸载按钮应可用
    target = next((iid for iid in rows if soft.tree.item(iid, "values")[4] == "可卸载"), None)
    if target:
        soft.tree.selection_set(target)
        soft.update()
        assert not soft.uninstall_btn.instate(["disabled"]), "可卸载项应启用卸载按钮"
        print("可卸载项选中后卸载按钮可用")
    soft.destroy()

    # ---- 主界面：隔离区释放路径必须存在 ----
    main = app_mod.App()
    main.withdraw()
    main.update()

    def buttons(widget):
        out = []
        for child in widget.winfo_children():
            if isinstance(child, app_mod.ttk.Button):
                out.append(child.cget("text"))
            out.extend(buttons(child))
        return out

    texts = buttons(main)
    print("主界面按钮：", " | ".join(texts))
    assert "清空隔离区" in texts, "缺少彻底删除隔离区的入口"
    assert "还原上次" in texts
    assert "导出诊断" in texts, "缺少诊断导出入口"
    assert "关于" in texts, "缺少关于页入口"
    about = app_mod.AboutWindow(main)
    about.withdraw()
    about.update()
    text = about.text.get("1.0", "end")
    assert "版本" in text and "机器码" in text, text[:200]
    with mock.patch.object(app_mod.messagebox, "showinfo"):
        about.on_copy()
    pasted = about.clipboard_get()
    assert "反馈信息" in pasted, pasted[:120]
    about.destroy()
    print("关于页：版本、机器码、复制反馈都正常")
    assert callable(getattr(main, "on_purge_all", None)), "on_purge_all 未实现"
    from core.cleaner import Quarantine

    q = Quarantine()
    print(f"隔离区：{q.root}，占用 {q.total_size()} 字节")

    # ---- 空态引导 ----
    tops = main.tree.get_children()
    assert any(iid.startswith("hint:") for iid in tops), "未扫描时应显示引导行"
    print("空态引导：", main.tree.item(tops[0], "text").strip())

    # ---- 扫完渲染 + 说明窗口 ----
    from core import scanner
    from core.rules import DEFAULT_RULES, get_rule

    main.result = scanner.scan_all(DEFAULT_RULES)
    main._render_tree(main.result)
    main.update()
    tops = main.tree.get_children()
    assert not any(iid.startswith("hint:") for iid in tops), "扫描后不应残留引导行"
    rule_ids = [
        iid
        for cat in tops
        if cat.startswith("cat:")
        for iid in main.tree.get_children(cat)
        if get_rule(iid)
    ]
    assert rule_ids, "扫描后应渲染出规则行"
    rule = get_rule(rule_ids[0])
    main._show_rule_detail(rule)
    main.update()
    dialogs = [w for w in main.winfo_children() if isinstance(w, app_mod.tk.Toplevel)]
    assert dialogs and "说明" in dialogs[-1].title(), "规则说明窗口没建出来"
    print("说明窗口：", dialogs[-1].title())
    dialogs[-1].destroy()

    # ---- 失败清单窗口 ----
    main._show_failures([(r"C:\Temp\a.tmp", "PermissionError: 拒绝访问")])
    main.update()
    dialogs = [w for w in main.winfo_children() if isinstance(w, app_mod.tk.Toplevel)]
    assert dialogs and "没清掉" in dialogs[-1].title(), "失败清单窗口没建出来"
    print("失败清单窗口：", dialogs[-1].title())
    dialogs[-1].destroy()

    # ---- 导出诊断 ----
    out = Path(app_mod.paths.data_dir("tmp")) / "pcclean-diag-smoke.txt"
    orig_save = app_mod.filedialog.asksaveasfilename
    orig_info = app_mod.messagebox.showinfo
    app_mod.filedialog.asksaveasfilename = lambda **kwargs: str(out)
    app_mod.messagebox.showinfo = lambda *args, **kwargs: None
    try:
        main.on_export_diag()
    finally:
        app_mod.filedialog.asksaveasfilename = orig_save
        app_mod.messagebox.showinfo = orig_info
    content = out.read_text(encoding="utf-8-sig")
    assert "机器码" in content and "授权状态" in content and "最近一次扫描结果" in content
    print(f"诊断导出：{out.name}，{len(content)} 字符")
    out.unlink(missing_ok=True)

    # ---- 细节层：DPI 缩放 / 表头排序 / 分类联动 ----
    assert main.ui_scale >= 1.0, f"缩放比例异常：{main.ui_scale}"
    assert int(main.tree.cget("height")) >= 0

    size_of = {rs.rule.id: rs.total_size for rs in main.result.rules}
    main._set_sort("size")            # 首次点"大小"：从大到小
    assert "▼" in main.tree.heading("size")["text"], main.tree.heading("size")["text"]
    cat_ids = [iid for iid in main.tree.get_children() if iid.startswith("cat:")]
    assert cat_ids, "排序后分类行丢了"
    cat = cat_ids[0]
    kids = [iid for iid in main.tree.get_children(cat) if app_mod.get_rule(iid) is not None]
    sizes = [size_of.get(iid, 0) for iid in kids]
    assert sizes == sorted(sizes, reverse=True), f"大小排序不对：{sizes}"

    main._set_sort("size")            # 再点一次：从小到大
    assert "▲" in main.tree.heading("size")["text"]
    cat = [iid for iid in main.tree.get_children() if iid.startswith("cat:")][0]
    kids = [iid for iid in main.tree.get_children(cat) if app_mod.get_rule(iid) is not None]
    sizes = [size_of.get(iid, 0) for iid in kids]
    assert sizes == sorted(sizes), f"升序不对：{sizes}"

    main._set_sort("risk")
    assert "▼" in main.tree.heading("risk")["text"]

    # 点分类行 = 整类勾选 / 整类取消（首次点击的结果取决于默认勾选状态）
    main._toggle_category(cat)
    marks = {main.tree.set(iid, "sel") for iid in kids}
    assert len(marks) == 1, f"整类点击后状态不一致：{marks}"
    first_mark = marks.pop()
    assert main.tree.set(cat, "sel") == first_mark, "分类行没同步成子项状态"
    flip = "☐" if first_mark == "☑" else "☑"
    main._toggle_category(cat)
    assert {main.tree.set(iid, "sel") for iid in kids} == {flip}, "再点一次没有整体翻转"
    assert main.tree.set(cat, "sel") == flip, "分类行没跟着翻转"
    print(f"细节层：缩放 {main.ui_scale:.2f}、排序与整类勾选正常（{cat}，{len(kids)} 条）")

    # ---- 大文件 / 重复文件窗口 ----
    large = app_mod.LargeFilesWindow(main)
    large.withdraw()
    assert large.tree is not None
    assert "大文件" in large.title()
    assert large.drive_var.get(), "大文件页缺「扫描范围」盘符选择"
    large.destroy()

    dup = app_mod.DuplicatesWindow(main)
    dup.withdraw()
    assert dup.tree is not None
    assert "重复" in dup.title()
    assert dup.drive_var.get(), "重复文件页缺「扫描范围」盘符选择"
    dup.destroy()

    # ---- 其他盘垃圾 ----
    junk = app_mod.OtherDrivesWindow(main)
    junk.withdraw()
    assert "其他盘" in junk.title()
    junk.on_scan()
    for _ in range(200):
        junk.update()
        junk.update_idletasks()
        time.sleep(0.02)
        if not getattr(junk, "_scanning", False) and junk.items:
            break
    assert junk.tree.get_children(), "其他盘垃圾没扫出任何条目"
    movable = [item for item in junk.items if item.movable]
    total = sum(item.size for item in movable)
    print(
        "其他盘垃圾：%d 项（能清 %d 项 / %s）"
        % (len(junk.items), len(movable), app_mod.winutil.human_size(total))
    )
    junk.destroy()

    # 「所有数据盘」要出现在大文件/重复文件的扫描范围里
    for win_cls in (app_mod.LargeFilesWindow, app_mod.DuplicatesWindow):
        probe = win_cls(main)
        probe.withdraw()
        values = [label for label, _letter in probe._drive_options]
        assert any("所有数据盘" in str(value) for value in values), values
        probe.destroy()
    print("跨盘范围：大文件/重复文件都能选「所有数据盘」")

    # ---- 磁盘空间分析 ----
    disk = app_mod.DiskWindow(main)
    disk.withdraw()
    assert "磁盘" in disk.title()
    assert disk.tree is not None
    assert disk.drive_var.get(), "磁盘空间页缺盘符选择"
    print(f"磁盘空间：范围 {disk.drive_var.get()}")
    disk.destroy()

    # ---- 重装向导 ----
    wiz = app_mod.ReinstallWindow(main)
    wiz.withdraw()
    assert "重装" in wiz.title()
    assert wiz.info_text is not None
    assert wiz.folder_tree is not None
    assert "pnputil" in wiz.guide_text.get("1.0", "end")
    wiz.destroy()

    # ---- 启动项管理 ----
    st = app_mod.StartupWindow(main)
    st.withdraw()
    assert "启动项" in st.title()
    rows = st.tree.get_children()
    missing = [iid for iid in rows if not str(st.tree.set(iid, "purpose")).strip()]
    assert not missing, "有启动项没写「这个是干什么的」：%s" % missing[:3]
    assert len(rows) == len(st.items), (len(rows), len(st.items))
    assert "共" in st.summary.cget("text")
    st._check_all(True)
    checked = [iid for iid in st.tree.get_children() if st.tree.set(iid, "check") == "☑"]
    assert checked, "全开之后一个都没勾上"
    toggleable = {it.id for it in st.items if it.can_toggle and it.enabled}
    assert set(checked) <= toggleable, "只读项或已关闭项不该被勾上"
    # 真正点"关闭"会动系统启动项，这里只验证接线：把 disable 换成假的
    calls: list = []
    with mock.patch.object(app_mod.startup, "disable", lambda it: calls.append(it.id) or ""), \
         mock.patch.object(app_mod.messagebox, "askyesno", lambda *a, **k: True), \
         mock.patch.object(app_mod.messagebox, "showinfo", lambda *a, **k: None):
        st.on_disable()
    assert calls, "点关闭没有调用 startup.disable"
    # 分类筛选：选"自动服务"后只剩服务行
    st._check_all(False)
    st.filter_var.set("自动服务")
    st._render_rows()
    only = st.tree.get_children()
    want = [it for it in st.items if it.source_label == "自动服务"]
    assert len(only) == len(want), (len(only), len(want))
    st.filter_var.set("全部")
    st._render_rows()
    print(
        "启动项管理：%d 项（筛选后服务 %d 项）、勾选与关闭接线正常（调用 %d 次 disable，未真动系统）"
        % (len(st.items), len(want), len(calls))
    )
    st.destroy()

    # 免费版点按钮应该走升级提示，而不是直接开窗
    class _Free:
        allows_pro_features = False
        label = "免费版"

    real_license = main.license
    main.license = _Free()
    upsells: list = []
    real_upsell = main._upsell
    main._upsell = lambda items: upsells.append([item.name for item in items])
    try:
        main.on_large_files()
        main.on_duplicates()
        main.on_reinstall()
    finally:
        main._upsell = real_upsell
        main.license = real_license
    assert upsells == [["大文件"], ["重复文件"], ["重装系统向导"]], upsells
    print("大文件/重复文件/重装向导：窗口可构建；免费版点击走升级提示")

    # 左侧「用法/按钮说明」栏
    text = main.sidebar_text_widget.get("1.0", "end")
    assert "怎么用" in text and "按钮是干什么的" in text
    assert "清空隔离区" in text and "重装向导" in text, "侧栏少了按钮说明"
    was_visible = bool(main.sidebar.winfo_manager())
    main._toggle_sidebar()
    main.update_idletasks()
    assert bool(main.sidebar.winfo_manager()) != was_visible, "收起/展开没生效"
    main._toggle_sidebar()
    main.update_idletasks()
    assert bool(main.sidebar.winfo_manager()) == was_visible, "再次切换没恢复"
    print(
        "侧栏：%d 条按钮说明、可收起展开（%s）"
        % (len(app_mod.BUTTON_HELP), "默认显示" if was_visible else "默认收起")
    )

    # 「这是做什么的」列：每个"读文件"的窗口都要有，而且真的能填出人话
    from core import diskusage, driveclean, dupes as dupes_mod, filedesc, largefiles

    big = app_mod.LargeFilesWindow(root)
    root.update_idletasks()
    assert "desc" in big.tree["columns"], big.tree["columns"]
    big.files = [largefiles.BigFile(r"D:\Movies\a.mp4", 3 * 1024 ** 3, 1700000000)]
    big._render()
    row = big.tree.item(big.tree.get_children("")[0])["values"]
    assert "视频" in str(row[-1]) and "GB" in str(row[-1]), row
    big.destroy()

    dup = app_mod.DuplicatesWindow(root)
    root.update_idletasks()
    assert "desc" in dup.tree["columns"], dup.tree["columns"]
    dup.groups = [dupes_mod.DupGroup(1024 ** 2, "d", [r"D:\a\one.mp4", r"D:\b\two.mp4"])]
    dup._render()
    group = dup.tree.get_children("")[0]
    assert "副本" in str(dup.tree.item(group)["values"][-1])
    child = dup.tree.get_children(group)[0]
    assert "副本" in str(dup.tree.item(child)["values"][-1])
    dup.destroy()

    disk = app_mod.DiskWindow(root)
    root.update_idletasks()
    assert "desc" in disk.tree["columns"], disk.tree["columns"]
    disk.path = r"D:\Movies"
    disk.entries = [
        diskusage.UsageEntry(r"D:\Movies", "剧集", True, 8 * 1024 ** 3, 1200),
        diskusage.UsageEntry(r"D:\Movies\a.mkv", "a.mkv", False, 2 * 1024 ** 3),
    ]
    disk._render()
    first = disk.tree.get_children("")[0]
    assert "文件夹" in str(disk.tree.item(first)["values"][-1])
    disk.destroy()

    other = app_mod.OtherDrivesWindow(root)
    root.update_idletasks()
    assert "desc" in other.tree["columns"], other.tree["columns"]
    other.items = [
        driveclean.JunkItem(
            "temp", "临时目录（Temp）", r"D:\Temp", 2 * 1024 ** 2, 6, "low", True,
            "程序运行时的临时文件，关掉程序后可以删；重启会重建", [r"D:\Temp\a.tmp"], True,
        )
    ]
    other._render()
    row = other.tree.item(other.tree.get_children("")[0])["values"]
    assert "临时文件" in str(row[3]), row
    other.destroy()
    print("说明列：大文件/重复文件/磁盘空间/其他盘垃圾 都能排出「这是做什么的」（%d 类）"
          % len(filedesc._KINDS))

    main.destroy()

    root.destroy()
    print("GUI 冒烟通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
