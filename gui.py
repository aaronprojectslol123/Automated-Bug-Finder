import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from threading import Thread
from queue import Queue, Empty
from urllib.parse import urlparse
from pathlib import Path
import matplotlib
matplotlib.use("TkAgg")
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from scanner import scan_website
from reporting import save_json, export_pdf
from dashboard import load_report, format_dashboard
from cve_checker import search_nvd


class BugFinderGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Automated Bug Finder")
        self.root.geometry("1050x780")
        self.root.configure(bg="#101820")
        self.queue = Queue()
        self.busy = False
        self.last_report = None
        self._build()
        self.root.after(150, self._poll_queue)

    def _build(self):
        tk.Label(
            self.root, text="AUTOMATED BUG FINDER",
            font=("Arial", 23, "bold"), bg="#101820", fg="#00ff88"
        ).pack(pady=(18, 3))

        tk.Label(
            self.root, text="Defensive Web Security Scanner Prototype",
            bg="#101820", fg="white", font=("Arial", 10)
        ).pack()

        tk.Label(
            self.root, text="Authorized target URL",
            bg="#101820", fg="white", font=("Arial", 10, "bold")
        ).pack(pady=(18, 4))

        self.url = tk.Entry(
            self.root, width=85, font=("Arial", 11),
            bg="#1b2836", fg="white", insertbackground="white"
        )
        self.url.pack(pady=4)
        self.url.insert(0, "http://127.0.0.1:8000")

        buttons = tk.Frame(self.root, bg="#101820")
        buttons.pack(pady=12)

        self.scan_btn = tk.Button(
            buttons, text="Security Scan", command=self.start_scan,
            bg="#00ff88", fg="#101820", width=16
        )
        self.scan_btn.grid(row=0, column=0, padx=4)

        self.dashboard_btn = tk.Button(
            buttons, text="View Dashboard", command=self.show_dashboard,
            bg="#00ff88", fg="#101820", width=16
        )
        self.dashboard_btn.grid(row=0, column=1, padx=4)

        self.chart_btn = tk.Button(
            buttons, text="Severity Chart", command=self.show_chart,
            bg="#00ff88", fg="#101820", width=16
        )
        self.chart_btn.grid(row=0, column=2, padx=4)

        self.pdf_btn = tk.Button(
            buttons, text="Export PDF", command=self.save_pdf,
            bg="#00ff88", fg="#101820", width=16
        )
        self.pdf_btn.grid(row=0, column=3, padx=4)

        cve_frame = tk.Frame(self.root, bg="#101820")
        cve_frame.pack(pady=5)
        tk.Label(cve_frame, text="Optional NVD lookup — product:", bg="#101820", fg="white").grid(row=0, column=0)
        self.product = tk.Entry(cve_frame, width=20)
        self.product.grid(row=0, column=1, padx=4)
        tk.Label(cve_frame, text="Version:", bg="#101820", fg="white").grid(row=0, column=2)
        self.version = tk.Entry(cve_frame, width=12)
        self.version.grid(row=0, column=3, padx=4)
        self.cve_btn = tk.Button(cve_frame, text="Search CVEs", command=self.start_cve_lookup)
        self.cve_btn.grid(row=0, column=4, padx=4)

        self.status = tk.Label(self.root, text="STATUS: READY", bg="#101820", fg="#00ff88")
        self.status.pack(pady=4)

        self.progress = ttk.Progressbar(self.root, mode="indeterminate", length=420)
        self.progress.pack(pady=5)

        self.output = tk.Text(
            self.root, height=25, wrap="word",
            bg="#1b2836", fg="white", insertbackground="white",
            font=("Consolas", 9)
        )
        self.output.pack(fill="both", expand=True, padx=18, pady=12)

        note = (
            "Use only on systems you own or are explicitly authorized to test. "
            "Checks are passive indicators, not proof of exploitability."
        )
        tk.Label(self.root, text=note, bg="#101820", fg="#ffcc66", wraplength=950).pack(pady=(0, 10))

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for button in (self.scan_btn, self.dashboard_btn, self.chart_btn, self.pdf_btn, self.cve_btn):
            button.config(state=state)
        if busy:
            self.progress.start(10)
            self.status.config(text="STATUS: RUNNING", fg="#ffcc00")
        else:
            self.progress.stop()

    def _run_worker(self, func, *args):
        if self.busy:
            return
        self._set_busy(True)

        def work():
            try:
                self.queue.put(("success", func(*args)))
            except Exception as exc:
                self.queue.put(("error", str(exc)))

        Thread(target=work, daemon=True).start()

    def _poll_queue(self):
        try:
            status, result = self.queue.get_nowait()
            self._set_busy(False)
            self.output.delete("1.0", tk.END)
            if status == "error":
                self.output.insert(tk.END, "ERROR:\n" + result)
                self.status.config(text="STATUS: ERROR", fg="#ff6666")
            else:
                if isinstance(result, dict):
                    self.last_report = result
                    save_json(result)
                    self.output.insert(tk.END, format_dashboard(result))
                else:
                    self.output.insert(tk.END, str(result))
                self.status.config(text="STATUS: COMPLETED", fg="#00ff88")
        except Empty:
            pass
        self.root.after(150, self._poll_queue)

    def start_scan(self):
        target = self.url.get().strip()
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            messagebox.showerror("Invalid URL", "Enter a valid http:// or https:// URL.")
            return
        if not messagebox.askyesno(
            "Authorization confirmation",
            "Do you own this target or have explicit permission to test it? "
            "The scanner performs limited, non-destructive checks."
        ):
            return
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, "Scanning authorized target. Please wait...\n")
        self._run_worker(scan_website, target, 10)

    def show_dashboard(self):
        report = load_report()
        self.last_report = report
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, format_dashboard(report))

    def show_chart(self):
        report = self.last_report or load_report()
        if not report:
            messagebox.showinfo("No report", "Run a scan first.")
            return
        summary = report.get("severity_summary", {})
        labels = ["High", "Medium", "Low", "Informational"]
        values = [
            summary.get("high", 0), summary.get("medium", 0),
            summary.get("low", 0), summary.get("informational", 0)
        ]
        if sum(values) == 0:
            messagebox.showinfo("No findings", "There are no findings to chart yet.")
            return

        chart_window = tk.Toplevel(self.root)
        chart_window.title("Finding Severity Chart")
        figure = Figure(figsize=(6, 4), dpi=100)
        axis = figure.add_subplot(111)
        nonzero = [(label, value) for label, value in zip(labels, values) if value > 0]
        axis.pie([v for _, v in nonzero], labels=[k for k, _ in nonzero], autopct="%1.0f%%")
        axis.set_title("Findings by Severity")
        canvas = FigureCanvasTkAgg(figure, master=chart_window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)

    def save_pdf(self):
        report = self.last_report or load_report()
        if not report:
            messagebox.showinfo("No report", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            initialfile="security_report.pdf"
        )
        if path:
            try:
                export_pdf(report, path)
                messagebox.showinfo("Saved", f"PDF report saved:\n{path}")
            except Exception as exc:
                messagebox.showerror("PDF error", str(exc))

    def start_cve_lookup(self):
        product = self.product.get().strip()
        version = self.version.get().strip()
        if not product or not version:
            messagebox.showwarning("Missing details", "Enter a product and version.")
            return
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, "Looking up public CVE advisories...\n")
        self._run_worker(search_nvd, product, version, 5)


def launch_gui():
    root = tk.Tk()
    BugFinderGUI(root)
    root.mainloop()
