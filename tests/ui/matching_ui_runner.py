import json
import os
import sys
import traceback


def _add_paths() -> None:
    root = os.environ["REAI_UI_ROOT"]
    pyver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    suffixes = [
        "vendor",
        "vendor/site-packages",
        "vendor/Lib/site-packages",
        f"vendor/lib/{pyver}/site-packages",
        f"vendor/{pyver}/site-packages",
    ]
    for base in (root, os.path.join(root, "reai_toolkit")):
        for suffix in suffixes:
            path = os.path.join(base, suffix)
            if os.path.isdir(path) and path not in sys.path:
                sys.path.insert(0, path)
    if root not in sys.path:
        sys.path.insert(0, root)


def _run(report: dict) -> None:
    from unittest.mock import MagicMock

    from reai_toolkit.app.components.dialogs.matching_dialog import MatchingDialog
    from reai_toolkit.app.core.qt_compat import QtWidgets
    from reai_toolkit.app.services.matching.schema import ValidFunction

    qapp = QtWidgets.QApplication.instance()
    function_ids = {1, 2}
    dialog = MatchingDialog(
        valid_functions=[
            ValidFunction(
                function_id=i, mangled_name=f"f{i}", demangled_name=f"f{i}", vaddr=0x1000 + i
            )
            for i in function_ids
        ],
        func_map={},
        matching_service=MagicMock(),
        rename_service=MagicMock(),
        data_types_service=MagicMock(),
    )
    dialog.show()
    qapp.processEvents()

    report["all_functions_selected_by_default"] = dialog._selected_functions == function_ids

    dialog.function_update_state(check_all=False)
    dialog.reset_all()
    report["reset_selects_all_functions"] = dialog._selected_functions == function_ids

    dialog.show_results_page()
    dialog.ui.cancelButton1.click()
    qapp.processEvents()
    report["results_back_keeps_dialog_open"] = dialog.isVisible()
    report["results_back_returns_to_selection"] = dialog.ui.stack.currentIndex() == 0

    dialog.close()
    qapp.processEvents()
    report["ok"] = not report["errors"]


def main() -> None:
    import ida_auto
    import ida_pro

    report = {
        "ok": False,
        "errors": [],
        "all_functions_selected_by_default": False,
        "reset_selects_all_functions": False,
        "results_back_keeps_dialog_open": False,
        "results_back_returns_to_selection": False,
    }
    ida_auto.auto_wait()
    try:
        _add_paths()
        _run(report)
    except Exception:
        report["errors"].append(traceback.format_exc())
    with open(os.environ["REAI_UI_REPORT"], "w") as fh:
        json.dump(report, fh)
    ida_pro.qexit(0)


main()
