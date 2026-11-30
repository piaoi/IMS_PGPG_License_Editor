#!/usr/bin/env python3
"""Read-only verifier for the split PGFA guard certificate and IMS/PGPG licences."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any, Dict, Optional, Sequence


class ValidationError(Exception):
    pass


def load_core() -> Any:
    path = Path(__file__).resolve().with_name("IMS_PGPG授权编辑器.py")
    spec = importlib.util.spec_from_file_location("ims_pgpg_license_core", path)
    if spec is None or spec.loader is None:
        raise ValidationError(f"无法加载核心程序：{path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_split(
    guard_cer: Path,
    license_cer: Path,
    ims_license: Path,
    pgpg_license: Path,
    properties: Path,
) -> Dict[str, Any]:
    core = load_core()
    for label, path in (
        ("启动保护 pangus.cer", guard_cer),
        ("License 解密 CER", license_cer),
        ("ims.license", ims_license),
        ("pgpg.license", pgpg_license),
        ("ims.properties", properties),
    ):
        if not path.is_file():
            raise ValidationError(f"{label} 不存在：{path}")

    try:
        property_values = core.read_ims_properties(properties)
        guard_result = core.run_java_guard_verifier(guard_cer)
        if property_values["licensor.file.name"] != license_cer.name:
            raise ValidationError(
                "ims.properties 的 licensor.file.name 与所选 License 解密 CER 文件名不一致："
                f"{property_values['licensor.file.name']} != {license_cer.name}"
            )

        last_error: Optional[Exception] = None
        for encoding in ("UTF-8", "GB18030"):
            try:
                ims_document = core.decode_license_document(
                    license_cer, ims_license, encoding
                )
                pgpg_document = core.decode_license_document(
                    license_cer, pgpg_license, encoding
                )
                common = core.common_config_from_documents(
                    ims_document, pgpg_document
                )
                ims_check = core.inspect_license(
                    license_cer,
                    ims_license,
                    property_values["licensor.name"],
                    encoding,
                )
                pgpg_check = core.inspect_license(
                    license_cer,
                    pgpg_license,
                    property_values["licensor.name"],
                    encoding,
                )
                break
            except Exception as exc:
                last_error = exc
        else:
            raise ValidationError(f"IMS/PGPG 解密失败：{last_error}")

        for partner, inspection in (("IMS", ims_check), ("PGPG", pgpg_check)):
            verification = inspection["verification"]
            if verification.get("clientSign") is not True:
                raise ValidationError(f"{partner} clientSign 验证失败")
            if verification.get("licensorSign") is not True:
                raise ValidationError(f"{partner} licensorSign 验证失败")

        return {
            "status": "PASS",
            "toolVersion": core.TOOL_VERSION,
            "textEncoding": encoding,
            "properties": property_values,
            "pgfaStartupGuard": {
                "passed": True,
                "javaResult": guard_result,
                "file": guard_cer.name,
                "sha256": core.sha256_file(guard_cer),
            },
            "licenseCertificate": {
                "file": license_cer.name,
                "sha256": core.sha256_file(license_cer),
            },
            "commonConfiguration": {
                "data": common["data"],
                "userTotalNum": common["userTotalNum"],
                "productCount": len(common["products"]),
                "keyLicenseQuantities": core.key_license_quantities(
                    common["products"]
                ),
                "products": common["products"],
                "device": common["device"],
            },
            "ims": {
                "file": ims_license.name,
                "sha256": core.sha256_file(ims_license),
                "verification": ims_check["verification"],
                "data": ims_check["data"],
            },
            "pgpg": {
                "file": pgpg_license.name,
                "sha256": core.sha256_file(pgpg_license),
                "verification": pgpg_check["verification"],
                "data": pgpg_check["data"],
            },
        }
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError(str(exc)) from exc


def summary(report: Dict[str, Any]) -> str:
    common = report["commonConfiguration"]
    data = common["data"]
    quantities = common.get("keyLicenseQuantities", {})
    return "\n".join(
        (
            "验证结果：PASS",
            "PGFA 启动保护：True",
            "IMS clientSign / licensorSign：True / True",
            "PGPG clientSign / licensorSign：True / True",
            "IMS/PGPG 公共配置一致：True",
            "",
            "licensor.name：" + report["properties"]["licensor.name"],
            "licensor.file.name："
            + report["properties"]["licensor.file.name"],
            "MAC：" + str(data.get("clientMac", "")),
            "开始时间：" + str(data.get("startDate", "")),
            "结束时间：" + str(data.get("endDate", "")),
            "用户总数：" + str(common["userTotalNum"]),
            "产品数量：" + str(common["productCount"]),
            "MES 产线数（clientNum）："
            + str(quantities.get("SYSTEM_IMS_MES", "未授权")),
            "SMT 产线数（clientNum）："
            + str(quantities.get("SYSTEM_IMS_MES_SMT", "未授权")),
            "WMS 仓库数（clientNum）："
            + str(quantities.get("SYSTEM_IMS_WMS", "未授权")),
            "SSOP 客户端数（clientNum）："
            + str(quantities.get("SYSTEM_IMS_SSOP", "未授权")),
            "IOT 设备/客户端数（clientNum）："
            + str(quantities.get("SYSTEM_IMS_IOT", "未授权")),
            "设备配置：" + json.dumps(common["device"], ensure_ascii=False),
            "",
            "启动保护 CER SHA256：" + report["pgfaStartupGuard"]["sha256"],
            "License CER SHA256：" + report["licenseCertificate"]["sha256"],
            "ims.license SHA256：" + report["ims"]["sha256"],
            "pgpg.license SHA256：" + report["pgpg"]["sha256"],
        )
    )


def launch_gui() -> None:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:
        raise ValidationError("当前 Python 没有安装 Tkinter") from exc

    class App:
        def __init__(self, root: Any) -> None:
            self.root = root
            self.root.title("IMS / PGPG 双证书 License 解析验证")
            self.root.geometry("980x720")
            self.root.minsize(840, 600)
            self.values = {
                key: tk.StringVar(value="")
                for key in ("guard", "cert", "ims", "pgpg", "properties")
            }
            self.last_report: Optional[Dict[str, Any]] = None
            self.setup_ui(ttk, tk, filedialog, messagebox)

        def setup_ui(self, ttk: Any, tk: Any, filedialog: Any, messagebox: Any) -> None:
            outer = ttk.Frame(self.root, padding=12)
            outer.pack(fill="both", expand=True)
            box = ttk.LabelFrame(outer, text="只读验证文件", padding=10)
            box.pack(fill="x", pady=(0, 10))
            box.columnconfigure(1, weight=1)
            rows = (
                ("启动保护 pangus.cer：", "guard", "*.cer"),
                ("License 解密 CER：", "cert", "*.cer"),
                ("ims.license：", "ims", "*.license"),
                ("pgpg.license：", "pgpg", "*.license"),
                ("ims.properties：", "properties", "*.properties"),
            )
            for row, (label, key, pattern) in enumerate(rows):
                ttk.Label(box, text=label).grid(row=row, column=0, sticky="e", pady=4)
                ttk.Entry(box, textvariable=self.values[key]).grid(
                    row=row, column=1, sticky="ew", padx=6, pady=4
                )
                ttk.Button(
                    box,
                    text="浏览",
                    command=lambda k=key, p=pattern: self.browse(
                        k, p, filedialog
                    ),
                ).grid(row=row, column=2, pady=4)
            actions = ttk.Frame(box)
            actions.grid(row=5, column=1, sticky="w", pady=(7, 0))
            ttk.Button(
                actions,
                text="解析并验证",
                command=lambda: self.validate(messagebox),
            ).pack(side="left", padx=(0, 6))
            self.export_button = ttk.Button(
                actions,
                text="导出完整 JSON",
                command=lambda: self.export(filedialog, messagebox),
                state="disabled",
            )
            self.export_button.pack(side="left", padx=6)
            result_box = ttk.LabelFrame(outer, text="验证结果", padding=8)
            result_box.pack(fill="both", expand=True)
            self.result = tk.Text(result_box, wrap="none")
            ybar = ttk.Scrollbar(result_box, orient="vertical", command=self.result.yview)
            xbar = ttk.Scrollbar(result_box, orient="horizontal", command=self.result.xview)
            self.result.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
            self.result.grid(row=0, column=0, sticky="nsew")
            ybar.grid(row=0, column=1, sticky="ns")
            xbar.grid(row=1, column=0, sticky="ew")
            result_box.rowconfigure(0, weight=1)
            result_box.columnconfigure(0, weight=1)

        def browse(self, key: str, pattern: str, filedialog: Any) -> None:
            path = filedialog.askopenfilename(
                filetypes=(("对应文件", pattern), ("所有文件", "*"))
            )
            if path:
                self.values[key].set(path)
                if key == "guard" and not self.values["cert"].get().strip():
                    self.values["cert"].set(path)

        def validate(self, messagebox: Any) -> None:
            try:
                report = validate_split(
                    Path(self.values["guard"].get().strip()),
                    Path(self.values["cert"].get().strip()),
                    Path(self.values["ims"].get().strip()),
                    Path(self.values["pgpg"].get().strip()),
                    Path(self.values["properties"].get().strip()),
                )
                self.last_report = report
                self.result.delete("1.0", "end")
                self.result.insert("1.0", summary(report))
                self.export_button.configure(state="normal")
                messagebox.showinfo(
                    "验证通过",
                    "PGFA 启动保护、IMS/PGPG 解密、签名和公共配置全部通过。",
                    parent=self.root,
                )
            except Exception as exc:
                self.last_report = None
                self.export_button.configure(state="disabled")
                self.result.delete("1.0", "end")
                self.result.insert("1.0", "验证失败\n\n" + str(exc))
                messagebox.showerror("验证失败", str(exc), parent=self.root)

        def export(self, filedialog: Any, messagebox: Any) -> None:
            if self.last_report is None:
                return
            path = filedialog.asksaveasfilename(
                defaultextension=".json",
                initialfile="split-license-validation.json",
                filetypes=(("JSON", "*.json"), ("所有文件", "*")),
            )
            if not path:
                return
            Path(path).write_text(
                json.dumps(self.last_report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            messagebox.showinfo("导出完成", path, parent=self.root)

    root = tk.Tk()
    App(root)
    root.mainloop()


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective = list(sys.argv[1:] if argv is None else argv)
    if not effective:
        launch_gui()
        return 0
    parser = argparse.ArgumentParser(description="只读验证 IMS/PGPG 双证书部署包")
    parser.add_argument("guard_cer")
    parser.add_argument("license_cer")
    parser.add_argument("ims_license")
    parser.add_argument("pgpg_license")
    parser.add_argument("properties")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(effective)
    try:
        report = validate_split(
            Path(args.guard_cer),
            Path(args.license_cer),
            Path(args.ims_license),
            Path(args.pgpg_license),
            Path(args.properties),
        )
        print(summary(report))
        if args.output:
            Path(args.output).write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        return 0
    except ValidationError as exc:
        print("验证失败：" + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
