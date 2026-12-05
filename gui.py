"""
gui.py - a simple Tkinter window for the Password Strength Analyzer.

Run with:  python gui.py

The result updates as you type. The password is hidden by default;
tick "Show password" to see it.
"""

import tkinter as tk
from tkinter import ttk

from analyzer import analyze_password

# Colour for each strength category
COLOURS = {
    "Weak": "#d32f2f",          # red
    "Medium": "#957000",        # dark yellow for readable text
    "Strong": "#1565c0",        # blue
    "Very Strong": "#1b5e20",   # dark green
}


class PasswordApp:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Analyzer")
        root.geometry("520x480")
        root.resizable(False, False)

        frame = ttk.Frame(root, padding=20)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Password Strength Analyzer",
                  font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Checked on this computer only. Nothing is saved or sent.",
                  foreground="gray").pack(anchor="w", pady=(0, 15))

        # Password input box (hidden with *)
        ttk.Label(frame, text="Enter a password:").pack(anchor="w")
        self.password_var = tk.StringVar()
        self.password_var.trace_add("write", self.update_result)  # re-check on every key press
        self.entry = ttk.Entry(frame, textvariable=self.password_var, show="*", width=50,
                               font=("Segoe UI", 12))
        self.entry.pack(anchor="w", fill="x", pady=(2, 4))
        self.entry.focus()

        self.show_var = tk.BooleanVar()
        ttk.Checkbutton(frame, text="Show password", variable=self.show_var,
                        command=self.toggle_show).pack(anchor="w", pady=(0, 10))

        # Strength label and progress bar
        self.category_label = tk.Label(frame, text="Strength: -", font=("Segoe UI", 13, "bold"))
        self.category_label.pack(anchor="w")
        self.bar_style = ttk.Style(root)
        # Native themes can ignore custom fill colors. Use clam elements for this bar only.
        self.bar_style.element_create("Strength.trough", "from", "clam", "Horizontal.Progressbar.trough")
        self.bar_style.element_create("Strength.pbar", "from", "clam", "Horizontal.Progressbar.pbar")
        self.bar_style.layout("Strength.Horizontal.TProgressbar", [
            ("Strength.trough", {"sticky": "nswe", "children": [
                ("Strength.pbar", {"side": "left", "sticky": "ns"}),
            ]}),
        ])
        self.bar = ttk.Progressbar(frame, length=480, maximum=100,
                                   style="Strength.Horizontal.TProgressbar")
        self.bar.pack(anchor="w", pady=(4, 10))

        # Weaknesses and suggestions
        self.details = tk.Text(frame, height=12, width=60, wrap="word",
                               font=("Segoe UI", 10), relief="flat", background="#f5f5f5")
        self.details.pack(fill="both", expand=True)
        self.details.configure(state="disabled")

    def toggle_show(self):
        """Show or hide the password characters."""
        self.entry.configure(show="" if self.show_var.get() else "*")

    def update_result(self, *args):
        """Analyze the password and refresh the display."""
        password = self.password_var.get()
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")

        if not password:
            self.category_label.configure(text="Strength: -", foreground="black")
            self.bar["value"] = 0
            self.details.configure(state="disabled")
            return

        result = analyze_password(password)
        colour = COLOURS[result["category"]]
        self.category_label.configure(
            text=f"Strength: {result['category']}  ({result['score']}/100)", foreground=colour)
        self.bar_style.configure("Strength.Horizontal.TProgressbar", background=colour,
                                 lightcolor=colour, darkcolor=colour)
        self.bar["value"] = result["score"]

        if result["weaknesses"]:
            self.details.insert("end", "Weaknesses:\n")
            for item in result["weaknesses"]:
                self.details.insert("end", f"  - {item}\n")
            self.details.insert("end", "\n")
        self.details.insert("end", "Suggestions:\n")
        for item in result["suggestions"]:
            self.details.insert("end", f"  * {item}\n")
        self.details.configure(state="disabled")


if __name__ == "__main__":
    window = tk.Tk()
    PasswordApp(window)
    window.mainloop()
