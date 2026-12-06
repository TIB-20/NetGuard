
import customtkinter as ctk
from tkinter import filedialog, messagebox
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.backends.backend_pdf import PdfPages
from datetime import datetime
from pathlib import Path
import textwrap

from detector import detect_arp_spoofing


# Application Settings

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("NetGuard - Network Security")
app.geometry("1200x800")
app.minsize(950, 650)
app.configure(fg_color="#0B1120")

selected_file = ""
result = None
analysis_time = ""


# Reset Results

def clear_results():

    global result, analysis_time

    result = None
    analysis_time = ""

    for value in stat_values:
        value.configure(text="0")

    status_label.configure(
        text="Waiting for analysis...",
        text_color="#94A3B8"
    )

    result_box.configure(state="normal")
    result_box.delete("1.0", "end")
    result_box.configure(state="disabled")

    draw_chart(ax, None)
    canvas.draw()

    export_button.configure(state="disabled")


# Import PCAP File

def select_file():

    global selected_file

    file_path = filedialog.askopenfilename(
        title="Select PCAP File",
        filetypes=[
            ("Capture Files", "*.pcap *.pcapng"),
            ("All Files", "*.*")
        ]
    )

    if file_path:
        selected_file = file_path

        clear_results()

        file_label.configure(
            text=Path(selected_file).name
        )


# Reset Application

def reset_app():

    global selected_file

    selected_file = ""

    clear_results()

    file_label.configure(text="No file selected")


# Traffic Chart

def draw_chart(axis, data, dark=True):

    axis.clear()

    background = "#172235" if dark else "#FFFFFF"
    foreground = "#FFFFFF" if dark else "#111827"

    axis.set_facecolor(background)

    if data is None or data["total_packets"] == 0:

        axis.text(
            0.5, 0.5,
            "No data available",
            ha="center",
            va="center",
            color=foreground,
            transform=axis.transAxes
        )

        axis.set_axis_off()
        return

    suspicious = data["alert_count"]

    without_alerts = (
        data["arp_packets"] - suspicious
    )

    other_packets = (
        data["total_packets"] - data["arp_packets"]
    )

    sizes = [
        without_alerts,
        suspicious,
        other_packets
    ]

    labels = [
        "ARP without alerts",
        "Suspicious ARP",
        "Other protocols"
    ]

    colors = [
        "#22C55E",
        "#EF4444",
        "#64748B"
    ]

    items = [
        (size, label, color)
        for size, label, color
        in zip(sizes, labels, colors)
        if size > 0
    ]

    axis.pie(
        [item[0] for item in items],
        labels=[item[1] for item in items],
        colors=[item[2] for item in items],
        autopct="%1.1f%%",
        startangle=90,
        textprops={
            "color": foreground,
            "fontsize": 9
        },
        wedgeprops={"width": 0.35}
    )

    axis.text(
        0, 0.07,
        str(data["total_packets"]),
        ha="center",
        fontsize=24,
        color=foreground,
        fontweight="bold"
    )

    axis.text(
        0, -0.15,
        "Packets",
        ha="center",
        fontsize=10,
        color=foreground
    )

    axis.set_aspect("equal")
    axis.set_axis_off()


# Analyze PCAP File

def analyze_file():

    global result, analysis_time

    if not selected_file:
        messagebox.showwarning(
            "Warning",
            "Please select a PCAP file first."
        )
        return

    clear_results()

    try:

        result = detect_arp_spoofing(
            selected_file
        )

        analysis_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        keys = [
            "total_packets",
            "arp_packets",
            "devices",
            "alert_count"
        ]

        for label, key in zip(stat_values, keys):

            label.configure(
                text=str(result[key])
            )

        result_box.configure(state="normal")

        if result["arp_packets"] == 0:

            status_label.configure(
                text="No ARP packets found",
                text_color="#F59E0B"
            )

            result_box.insert(
                "end",
                "No ARP packets found.\n"
            )

        elif result["alert_count"] == 0:

            status_label.configure(
                text="No ARP Conflicts Detected",
                text_color="#4ADE80"
            )

            result_box.insert(
                "end",
                "No ARP conflicts detected.\n",
                "normal"
            )

        else:

            status_label.configure(
                text="WARNING: Possible ARP Spoofing!",
                text_color="#FB7185"
            )

            for alert in result["alerts"]:

                result_box.insert(
                    "end",
                    "WARNING: Possible ARP Spoofing!\n",
                    "danger"
                )

                result_box.insert(
                    "end",
                    f"Packet Number: {alert['packet']}\n"
                    f"IP Address: {alert['ip']}\n"
                    f"Original MAC: {alert['original_mac']}\n"
                    f"New MAC: {alert['new_mac']}\n"
                )

                result_box.insert(
                    "end",
                    "--------------------------------\n"
                )

        result_box.insert(
            "end", "\n===== ARP TABLE =====\n"
        )

        for ip, mac in result["arp_table"].items():

            result_box.insert(
                "end",
                f"{ip} --> {mac}\n"
            )

        result_box.configure(state="disabled")

        draw_chart(ax, result)
        canvas.draw()

        export_button.configure(state="normal")

    except Exception as error:

        clear_results()

        messagebox.showerror(
            "Analysis Error",
            str(error)
        )


# Export PDF Report

def export_report():

    if result is None:

        messagebox.showwarning(
            "Warning",
            "Please analyze a file first."
        )
        return

    save_path = filedialog.asksaveasfilename(
        defaultextension=".pdf",
        initialfile="NetGuard_Report.pdf",
        filetypes=[("PDF Report", "*.pdf")]
    )

    if not save_path:
        return

    lines = [
        "NETGUARD - INCIDENT RESPONSE REPORT",
        "",
        f"Analysis Date: {analysis_time}",
        f"Capture File: {Path(selected_file).name}",
        "",
        "1. NETWORK ANALYSIS SUMMARY",
        "",
        f"Total Packets: {result['total_packets']}",
        f"ARP Packets: {result['arp_packets']}",
        f"Detected IPs: {result['devices']}",
        f"Security Alerts: {result['alert_count']}",
        "",
        "2. SECURITY ALERTS",
        ""
    ]

    if result["arp_packets"] == 0:

        lines.append("No ARP packets available for analysis.")

    elif result["alert_count"] == 0:

        lines.append("No ARP conflicts detected.")

    else:

        for alert in result["alerts"]:

            lines.extend([
                "Possible ARP Spoofing",
                f"Packet Number: {alert['packet']}",
                f"IP Address: {alert['ip']}",
                f"Original MAC: {alert['original_mac']}",
                f"New MAC: {alert['new_mac']}",
                ""
            ])

    lines.extend([
        "",
        "3. OBSERVED ARP TABLE",
        ""
    ])

    for ip, mac in result["arp_table"].items():

        lines.append(f"{ip} --> {mac}")

    lines.extend([
        "",
        "4. RECOMMENDED ACTIONS",
        ""
    ])

    if result["alert_count"] > 0:

        lines.extend([
            "Verify the actual gateway MAC address.",
            "Investigate the conflicting network device.",
            "Preserve the original PCAP evidence.",
            "Isolate the device if the attack is confirmed.",
            "Monitor the network after recovery."
        ])

    else:

        lines.append(
            "Continue monitoring network traffic."
        )

    lines.extend([
        "",
        "5. LIMITATIONS",
        "",
        "MAC conflicts indicate suspicious activity.",
        "They do not prove that an attack occurred.",
        "Original MAC means the first observed MAC.",
        "This report covers the selected capture only."
    ])

    # Wrap long lines

    wrapped_lines = []

    for line in lines:

        wrapped_lines.extend(
            textwrap.wrap(line, width=85) or [""]
        )

    try:

        with PdfPages(save_path) as pdf:

            # Text report pages

            for start in range(
                0, len(wrapped_lines), 43
            ):

                page = Figure(
                    figsize=(8.27, 11.69),
                    facecolor="white"
                )

                page.text(
                    0.08, 0.96,
                    "NetGuard | Security Report",
                    fontsize=16,
                    fontweight="bold",
                    color="#0369A1",
                    va="top"
                )

                page.text(
                    0.08, 0.90,
                    "\n".join(
                        wrapped_lines[start:start + 43]
                    ),
                    fontsize=10,
                    family="monospace",
                    color="#111827",
                    va="top",
                    linespacing=1.4
                )

                pdf.savefig(page)

            # Chart report page

            chart_page = Figure(
                figsize=(8.27, 11.69),
                facecolor="white"
            )

            chart_axis = chart_page.add_subplot(111)

            draw_chart(
                chart_axis,
                result,
                dark=False
            )

            chart_page.suptitle(
                "NetGuard - Traffic Analysis",
                fontsize=18,
                color="#0369A1"
            )

            pdf.savefig(chart_page)

        messagebox.showinfo(
            "Success",
            "PDF report exported successfully!"
        )

    except Exception as error:

        messagebox.showerror(
            "Export Error",
            str(error)
        )


# Main Header

title = ctk.CTkLabel(
    app,
    text="NetGuard",
    font=("Arial", 42, "bold"),
    text_color="#38BDF8"
)

title.pack(pady=(15, 0))

subtitle = ctk.CTkLabel(
    app,
    text="ARP Spoofing Detection & Incident Response",
    font=("Arial", 16),
    text_color="#94A3B8"
)

subtitle.pack(pady=5)


# Control Buttons

buttons_frame = ctk.CTkFrame(
    app,
    fg_color="transparent"
)

buttons_frame.pack(pady=15)

import_button = ctk.CTkButton(
    buttons_frame,
    text="Import PCAP",
    width=160,
    height=42,
    command=select_file
)

import_button.pack(side="left", padx=8)

analyze_button = ctk.CTkButton(
    buttons_frame,
    text="Analyze Traffic",
    width=160,
    height=42,
    fg_color="#059669",
    hover_color="#047857",
    command=analyze_file
)

analyze_button.pack(side="left", padx=8)

export_button = ctk.CTkButton(
    buttons_frame,
    text="Export PDF Report",
    width=160,
    height=42,
    fg_color="#7C3AED",
    hover_color="#6D28D9",
    command=export_report,
    state="disabled"
)

export_button.pack(side="left", padx=8)

reset_button = ctk.CTkButton(
    buttons_frame,
    text="Reset",
    width=100,
    height=42,
    fg_color="#475569",
    command=reset_app
)

reset_button.pack(side="left", padx=8)


# Selected File Label

file_label = ctk.CTkLabel(
    app,
    text="No file selected",
    text_color="#94A3B8"
)

file_label.pack(pady=5)


# Statistics Cards

stats_frame = ctk.CTkFrame(
    app,
    fg_color="transparent"
)

stats_frame.pack(fill="x", padx=25, pady=15)


def create_card(name, color, column):

    card = ctk.CTkFrame(
        stats_frame,
        fg_color="#172235",
        corner_radius=15
    )

    card.grid(
        row=0,
        column=column,
        padx=7,
        sticky="nsew"
    )

    stats_frame.grid_columnconfigure(
        column,
        weight=1
    )

    ctk.CTkLabel(
        card,
        text=name,
        font=("Arial", 15),
        text_color="#94A3B8"
    ).pack(pady=(15, 5))

    value = ctk.CTkLabel(
        card,
        text="0",
        font=("Arial", 34, "bold"),
        text_color=color
    )

    value.pack(pady=(0, 15))

    return value


stat_values = [

    create_card("Total Packets", "#38BDF8", 0),

    create_card("ARP Packets", "#A78BFA", 1),

    create_card("Detected IPs", "#4ADE80", 2),

    create_card("Security Alerts", "#FB7185", 3)
]


# Security Status

status_label = ctk.CTkLabel(
    app,
    text="Waiting for analysis...",
    font=("Arial", 18, "bold"),
    text_color="#94A3B8"
)

status_label.pack(pady=8)


# Main Content Area

content_frame = ctk.CTkFrame(
    app,
    fg_color="transparent"
)

content_frame.pack(
    fill="both",
    expand=True,
    padx=25,
    pady=(5, 20)
)

content_frame.grid_columnconfigure(0, weight=2)
content_frame.grid_columnconfigure(1, weight=3)
content_frame.grid_rowconfigure(0, weight=1)


# Chart Section

chart_frame = ctk.CTkFrame(
    content_frame,
    fg_color="#172235",
    corner_radius=15
)

chart_frame.grid(
    row=0,
    column=0,
    sticky="nsew",
    padx=(0, 8)
)

ctk.CTkLabel(
    chart_frame,
    text="Traffic Analysis",
    font=("Arial", 19, "bold")
).pack(pady=10)

figure = Figure(
    figsize=(4, 3.5),
    facecolor="#172235"
)

ax = figure.add_subplot(111)

draw_chart(ax, None)

canvas = FigureCanvasTkAgg(
    figure,
    master=chart_frame
)

canvas.draw()

canvas.get_tk_widget().pack(
    fill="both",
    expand=True,
    padx=5,
    pady=5
)


# Results Section

results_frame = ctk.CTkFrame(
    content_frame,
    fg_color="#172235",
    corner_radius=15
)

results_frame.grid(
    row=0,
    column=1,
    sticky="nsew",
    padx=(8, 0)
)

ctk.CTkLabel(
    results_frame,
    text="Security Analysis Results",
    font=("Arial", 19, "bold")
).pack(pady=10)

result_box = ctk.CTkTextbox(
    results_frame,
    fg_color="#111827",
    font=("Consolas", 13),
    corner_radius=10
)

result_box.pack(
    fill="both",
    expand=True,
    padx=12,
    pady=(0, 12)
)

result_box.tag_config(
    "danger",
    foreground="#FB7185"
)

result_box.tag_config(
    "normal",
    foreground="#4ADE80"
)

result_box.configure(state="disabled")


# Footer

footer = ctk.CTkLabel(
    app,
    text="NetGuard v1.0 | Cyber Security Project",
    text_color="#64748B",
    font=("Arial", 12)
)

footer.pack(pady=(0, 10))


app.mainloop()
