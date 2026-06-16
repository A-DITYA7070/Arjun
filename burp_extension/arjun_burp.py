# -*- coding: utf-8 -*-
"""
ARJUN Scanner - Burp Suite Extension
======================================
Adds an ARJUN tab to Burp Suite with scan launcher,
live dashboard, and findings table.

Setup:
  1. Start ARJUN API:  python main.py server
  2. In Burp: Extender > Add > Extension Type: Python > Select this file
  3. Go to the ARJUN tab

Requires Jython standalone JAR configured in Burp > Extender > Options.
"""

from burp import IBurpExtender, ITab
from javax.swing import (
    JPanel, JButton, JLabel, JTextField, JTable, JScrollPane,
    JComboBox, JCheckBox, JSplitPane, JTextArea, JOptionPane,
    BorderFactory, SwingUtilities, Timer, BoxLayout,
)
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer
from javax.swing.event import ListSelectionListener
from java.awt import (
    BorderLayout, GridBagLayout, GridBagConstraints, FlowLayout,
    Color, Font, Dimension, Insets, Component,
)
from java.awt.event import ActionListener
from java.lang import Runnable
from java.net import URL
from java.io import BufferedReader, InputStreamReader, OutputStreamWriter
import json
import threading


# -- Colors --
BG_DARK = Color(13, 17, 23)
BG_CARD = Color(22, 27, 34)
BG_INPUT = Color(30, 36, 44)
BORDER_COLOR = Color(48, 54, 61)
TEXT_PRIMARY = Color(201, 209, 217)
TEXT_DIM = Color(139, 148, 158)
ACCENT = Color(88, 166, 255)
RED = Color(248, 81, 73)
ORANGE = Color(210, 153, 34)
GREEN = Color(63, 185, 80)
BLUE = Color(88, 166, 255)
BRIGHT_RED = Color(255, 68, 68)

SEVERITY_COLORS = {
    "critical": BRIGHT_RED,
    "high": RED,
    "medium": ORANGE,
    "low": BLUE,
    "info": TEXT_DIM,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


CATEGORY_LABELS = {
    "headers": "Header Security",
    "auth": "Authentication",
    "wordpress": "WordPress",
    "jwt": "JWT Security",
    "general": "General",
}


class CategoryClickListener(ActionListener):
    def __init__(self, extender, category):
        self.extender = extender
        self.category = category

    def actionPerformed(self, event):
        self.extender._on_category_click(self.category)


class ScanClickListener(ActionListener):
    def __init__(self, extender):
        self.extender = extender

    def actionPerformed(self, event):
        self.extender._on_scan_click(event)


class PollListener(ActionListener):
    def __init__(self, extender):
        self.extender = extender

    def actionPerformed(self, event):
        self.extender._poll_status()


class FindingSelectionListener(ListSelectionListener):
    def __init__(self, extender):
        self.extender = extender

    def valueChanged(self, event):
        self.extender._on_finding_selected(event)


class SeverityCellRenderer(DefaultTableCellRenderer):
    """Custom cell renderer that colors severity cells."""

    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, column):
        comp = DefaultTableCellRenderer.getTableCellRendererComponent(
            self, table, value, isSelected, hasFocus, row, column
        )
        if value:
            color = SEVERITY_COLORS.get(str(value).lower(), TEXT_DIM)
            comp.setForeground(color)
            comp.setFont(Font("Segoe UI", Font.BOLD, 12))
        if not isSelected:
            comp.setBackground(BG_DARK)
        return comp


class UIBuilder(Runnable):
    """Builds UI on EDT."""

    def __init__(self, extender, callbacks):
        self.extender = extender
        self.callbacks = callbacks

    def run(self):
        self.extender._build_ui(self.callbacks)


class StatsUpdater(Runnable):
    """Updates stats on EDT."""

    def __init__(self, extender, status, progress, counts, total):
        self.extender = extender
        self.status = status
        self.progress = progress
        self.counts = counts
        self.total = total

    def run(self):
        self.extender._update_stats(self.status, self.progress, self.counts, self.total)


class ScanDoneUpdater(Runnable):
    """Handles scan completion on EDT."""

    def __init__(self, extender, status):
        self.extender = extender
        self.status = status

    def run(self):
        self.extender._on_scan_done(self.status)


class ErrorUpdater(Runnable):
    """Sets error on EDT."""

    def __init__(self, extender, msg):
        self.extender = extender
        self.msg = msg

    def run(self):
        self.extender._set_error(self.msg)


class PollRunner(Runnable):
    """Polls in background thread."""

    def __init__(self, extender):
        self.extender = extender

    def run(self):
        self.extender._do_poll()


class ScanLauncher(Runnable):
    """Launches scan in background thread."""

    def __init__(self, extender, target):
        self.extender = extender
        self.target = target

    def run(self):
        self.extender._launch_scan(self.target)


class FindingsLoader(Runnable):
    """Loads findings in background thread."""

    def __init__(self, extender):
        self.extender = extender

    def run(self):
        self.extender._load_findings()


class TablePopulator(Runnable):
    """Populates table on EDT."""

    def __init__(self, extender, findings, endpoints, suppressed):
        self.extender = extender
        self.findings = findings
        self.endpoints = endpoints
        self.suppressed = suppressed

    def run(self):
        self.extender._populate_table(self.findings, self.endpoints, self.suppressed)


class PollingStarter(Runnable):
    """Starts polling on EDT."""

    def __init__(self, extender):
        self.extender = extender

    def run(self):
        self.extender._start_polling()


class BurpExtender(IBurpExtender, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Zero - Dimension")

        self._api_base = "http://127.0.0.1:8888"
        self._current_scan_id = None
        self._poll_timer = None
        self._findings_cache = []

        # Build UI on EDT
        builder = UIBuilder(self, callbacks)
        SwingUtilities.invokeLater(builder)

    def getTabCaption(self):
        return "Zero - Dimension"

    def getUiComponent(self):
        return self._main_panel

    # -- UI Construction --

    def _build_ui(self, callbacks):
        self._main_panel = JPanel(BorderLayout())
        self._main_panel.setBackground(BG_DARK)

        top_panel = self._build_config_panel()
        self._stats_panel = self._build_stats_panel()
        bottom_split = self._build_findings_panel()

        content = JPanel(BorderLayout())
        content.setBackground(BG_DARK)
        content.add(top_panel, BorderLayout.NORTH)

        inner_split = JSplitPane(JSplitPane.VERTICAL_SPLIT, self._stats_panel, bottom_split)
        inner_split.setDividerLocation(140)
        inner_split.setResizeWeight(0.0)
        inner_split.setBackground(BG_DARK)
        content.add(inner_split, BorderLayout.CENTER)

        self._main_panel.add(content, BorderLayout.CENTER)

        callbacks.addSuiteTab(self)
        self._callbacks.printOutput("[Zero-Dimension] Extension loaded. API: " + self._api_base)

    def _build_config_panel(self):
        panel = JPanel(GridBagLayout())
        panel.setBackground(BG_CARD)
        panel.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER_COLOR),
            BorderFactory.createEmptyBorder(12, 16, 12, 16),
        ))
        gbc = GridBagConstraints()
        gbc.insets = Insets(4, 6, 4, 6)
        gbc.fill = GridBagConstraints.HORIZONTAL

        # Row 0: Title
        gbc.gridx = 0
        gbc.gridy = 0
        gbc.gridwidth = 8
        title = JLabel("Zero - Dimension")
        title.setFont(Font("Segoe UI", Font.BOLD, 18))
        title.setForeground(ACCENT)
        panel.add(title, gbc)

        # Row 1: Target URL
        gbc.gridy = 1
        gbc.gridwidth = 1
        gbc.gridx = 0
        lbl = JLabel("Target:")
        lbl.setForeground(TEXT_PRIMARY)
        panel.add(lbl, gbc)

        gbc.gridx = 1
        gbc.gridwidth = 3
        gbc.weightx = 1.0
        self._target_field = JTextField("https://", 40)
        self._target_field.setBackground(BG_INPUT)
        self._target_field.setForeground(TEXT_PRIMARY)
        self._target_field.setCaretColor(TEXT_PRIMARY)
        panel.add(self._target_field, gbc)

        # API host
        gbc.gridx = 4
        gbc.gridwidth = 1
        gbc.weightx = 0.0
        lbl2 = JLabel("API:")
        lbl2.setForeground(TEXT_DIM)
        panel.add(lbl2, gbc)

        gbc.gridx = 5
        gbc.gridwidth = 1
        gbc.weightx = 0.3
        self._api_field = JTextField(self._api_base, 20)
        self._api_field.setBackground(BG_INPUT)
        self._api_field.setForeground(TEXT_PRIMARY)
        self._api_field.setCaretColor(TEXT_PRIMARY)
        panel.add(self._api_field, gbc)

        # Row 2: Options
        gbc.gridy = 2
        gbc.gridwidth = 1
        gbc.weightx = 0.0
        gbc.gridx = 0
        lbl3 = JLabel("LLM:")
        lbl3.setForeground(TEXT_PRIMARY)
        panel.add(lbl3, gbc)

        gbc.gridx = 1
        self._llm_combo = JComboBox(["ollama", "groq", "openai_compat", "azure"])
        self._llm_combo.setBackground(BG_INPUT)
        self._llm_combo.setForeground(TEXT_PRIMARY)
        panel.add(self._llm_combo, gbc)

        gbc.gridx = 2
        self._no_llm_cb = JCheckBox("No LLM")
        self._no_llm_cb.setForeground(TEXT_DIM)
        self._no_llm_cb.setBackground(BG_CARD)
        panel.add(self._no_llm_cb, gbc)

        gbc.gridx = 3
        self._no_nuclei_cb = JCheckBox("No Nuclei")
        self._no_nuclei_cb.setForeground(TEXT_DIM)
        self._no_nuclei_cb.setBackground(BG_CARD)
        panel.add(self._no_nuclei_cb, gbc)

        # Scan button
        gbc.gridx = 5
        gbc.gridwidth = 1
        self._scan_btn = JButton("Launch Scan")
        self._scan_btn.addActionListener(ScanClickListener(self))
        self._scan_btn.setBackground(ACCENT)
        self._scan_btn.setForeground(Color.WHITE)
        self._scan_btn.setFont(Font("Segoe UI", Font.BOLD, 13))
        panel.add(self._scan_btn, gbc)

        # Row 3: Status bar
        gbc.gridy = 3
        gbc.gridx = 0
        gbc.gridwidth = 8
        self._status_label = JLabel("Ready - Start Zero-Dimension API: python main.py server")
        self._status_label.setForeground(TEXT_DIM)
        self._status_label.setFont(Font("Segoe UI", Font.PLAIN, 11))
        panel.add(self._status_label, gbc)

        return panel

    def _build_stats_panel(self):
        panel = JPanel(FlowLayout(FlowLayout.LEFT, 16, 8))
        panel.setBackground(BG_DARK)
        panel.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12))

        self._stat_labels = {}
        stats_config = [
            ("status", "STATUS", TEXT_DIM, "Idle"),
            ("target", "TARGET", ACCENT, "-"),
            ("endpoints", "ENDPOINTS", TEXT_PRIMARY, "0"),
            ("total", "FINDINGS", TEXT_PRIMARY, "0"),
            ("critical", "CRITICAL", BRIGHT_RED, "0"),
            ("high", "HIGH", RED, "0"),
            ("medium", "MEDIUM", ORANGE, "0"),
            ("low", "LOW", BLUE, "0"),
            ("info", "INFO", TEXT_DIM, "0"),
            ("suppressed", "SUPPRESSED", TEXT_DIM, "0"),
        ]

        for item in stats_config:
            key = item[0]
            label_text = item[1]
            color = item[2]
            default_val = item[3]

            card = JPanel()
            card.setLayout(BoxLayout(card, BoxLayout.Y_AXIS))
            card.setBackground(BG_CARD)
            card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(8, 16, 8, 16),
            ))

            val_label = JLabel(default_val)
            val_label.setFont(Font("Segoe UI", Font.BOLD, 20))
            val_label.setForeground(color)
            val_label.setAlignmentX(Component.CENTER_ALIGNMENT)
            card.add(val_label)

            name_label = JLabel(label_text)
            name_label.setFont(Font("Segoe UI", Font.PLAIN, 10))
            name_label.setForeground(TEXT_DIM)
            name_label.setAlignmentX(Component.CENTER_ALIGNMENT)
            card.add(name_label)

            card.setPreferredSize(Dimension(110, 65))
            panel.add(card)
            self._stat_labels[key] = val_label

        return panel

    def _build_findings_panel(self):
        # Category filter panel
        self._category_panel = JPanel(FlowLayout(FlowLayout.LEFT, 4, 4))
        self._category_panel.setBackground(BG_DARK)
        self._category_panel.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8))
        self._active_category = "all"
        self._category_buttons = {}

        # Add "All" button
        all_btn = JButton("All")
        all_btn.setBackground(ACCENT)
        all_btn.setForeground(Color.WHITE)
        all_btn.setFont(Font("Segoe UI", Font.BOLD, 11))
        all_btn.addActionListener(CategoryClickListener(self, "all"))
        self._category_panel.add(all_btn)
        self._category_buttons["all"] = all_btn

        # Findings table
        columns = ["#", "Severity", "Confidence", "Category", "Title", "URL", "Check ID", "Nuclei"]
        self._table_model = DefaultTableModel(columns, 0)
        self._findings_table = JTable(self._table_model)
        self._findings_table.setBackground(BG_DARK)
        self._findings_table.setForeground(TEXT_PRIMARY)
        self._findings_table.setGridColor(BORDER_COLOR)
        self._findings_table.setSelectionBackground(BG_CARD)
        self._findings_table.setSelectionForeground(ACCENT)
        self._findings_table.setRowHeight(28)
        self._findings_table.setFont(Font("Segoe UI", Font.PLAIN, 12))
        self._findings_table.getTableHeader().setBackground(BG_CARD)
        self._findings_table.getTableHeader().setForeground(ACCENT)
        self._findings_table.getTableHeader().setFont(Font("Segoe UI", Font.BOLD, 12))

        # Column widths
        col_model = self._findings_table.getColumnModel()
        col_model.getColumn(0).setPreferredWidth(40)
        col_model.getColumn(1).setPreferredWidth(80)
        col_model.getColumn(2).setPreferredWidth(80)
        col_model.getColumn(3).setPreferredWidth(110)
        col_model.getColumn(4).setPreferredWidth(300)
        col_model.getColumn(5).setPreferredWidth(220)
        col_model.getColumn(6).setPreferredWidth(130)
        col_model.getColumn(7).setPreferredWidth(60)

        # Severity cell renderer
        col_model.getColumn(1).setCellRenderer(SeverityCellRenderer())

        table_scroll = JScrollPane(self._findings_table)
        table_scroll.setBackground(BG_DARK)
        table_scroll.getViewport().setBackground(BG_DARK)

        # Wrap category tabs + table together
        table_with_cats = JPanel(BorderLayout())
        table_with_cats.setBackground(BG_DARK)
        table_with_cats.add(self._category_panel, BorderLayout.NORTH)
        table_with_cats.add(table_scroll, BorderLayout.CENTER)

        # Detail panel
        self._detail_area = JTextArea(8, 80)
        self._detail_area.setBackground(BG_CARD)
        self._detail_area.setForeground(TEXT_PRIMARY)
        self._detail_area.setFont(Font("Consolas", Font.PLAIN, 12))
        self._detail_area.setEditable(False)
        self._detail_area.setLineWrap(True)
        self._detail_area.setWrapStyleWord(True)
        self._detail_area.setText("Select a finding to see details...")
        detail_scroll = JScrollPane(self._detail_area)
        detail_scroll.setBackground(BG_CARD)
        detail_scroll.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(BORDER_COLOR),
            "Finding Details",
        ))

        # Wire selection listener
        self._findings_table.getSelectionModel().addListSelectionListener(
            FindingSelectionListener(self)
        )

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_with_cats, detail_scroll)
        split.setDividerLocation(350)
        split.setResizeWeight(0.7)
        split.setBackground(BG_DARK)

        return split

    # -- Actions --

    def _on_scan_click(self, event):
        target = self._target_field.getText().strip()
        if not target or target == "https://":
            JOptionPane.showMessageDialog(
                self._main_panel, "Enter a target URL", "Error", JOptionPane.ERROR_MESSAGE
            )
            return

        self._api_base = self._api_field.getText().strip()
        self._scan_btn.setEnabled(False)
        self._scan_btn.setText("Scanning...")
        self._status_label.setText("Launching scan...")
        self._status_label.setForeground(ACCENT)

        # Clear previous
        self._table_model.setRowCount(0)
        self._detail_area.setText("")
        self._findings_cache = []

        # Launch in thread
        launcher = ScanLauncher(self, target)
        t = threading.Thread(target=launcher.run)
        t.setDaemon(True)
        t.start()

    def _launch_scan(self, target):
        try:
            payload = {
                "target": target,
                "proxy_enabled": True,
                "proxy_port": 8080,
                "llm_provider": str(self._llm_combo.getSelectedItem()),
                "no_llm": bool(self._no_llm_cb.isSelected()),
                "no_nuclei": bool(self._no_nuclei_cb.isSelected()),
            }

            resp = self._api_post("/scan", payload)
            if resp and "scan_id" in resp:
                self._current_scan_id = resp["scan_id"]
                SwingUtilities.invokeLater(PollingStarter(self))
            else:
                error = "Unknown error"
                if resp and "detail" in resp:
                    error = resp["detail"]
                elif not resp:
                    error = "API unreachable"
                SwingUtilities.invokeLater(ErrorUpdater(self, "Scan failed: " + str(error)))
        except Exception as e:
            SwingUtilities.invokeLater(ErrorUpdater(self, "API error: " + str(e)))

    def _start_polling(self):
        self._status_label.setText("Scan running... polling for updates")
        self._status_label.setForeground(GREEN)

        if self._poll_timer:
            self._poll_timer.stop()

        self._poll_timer = Timer(2000, PollListener(self))
        self._poll_timer.start()

    def _poll_status(self):
        runner = PollRunner(self)
        t = threading.Thread(target=runner.run)
        t.setDaemon(True)
        t.start()

    def _do_poll(self):
        try:
            data = self._api_get("/burp/scan/%d/status" % self._current_scan_id)
            if not data:
                return

            status = data.get("status", "unknown")
            progress = data.get("progress", "")
            counts = data.get("severity_counts", {})
            total = data.get("findings_count", 0)

            SwingUtilities.invokeLater(
                StatsUpdater(self, status, progress, counts, total)
            )

            if status in ("completed", "failed"):
                SwingUtilities.invokeLater(ScanDoneUpdater(self, status))

        except Exception as e:
            self._callbacks.printError("[Zero-Dimension] Poll error: " + str(e))

    def _update_stats(self, status, progress, counts, total):
        status_colors = {
            "queued": TEXT_DIM,
            "running": GREEN,
            "completed": GREEN,
            "failed": RED,
        }
        color = status_colors.get(status, TEXT_DIM)
        self._stat_labels["status"].setText(status.upper())
        self._stat_labels["status"].setForeground(color)
        target_text = self._target_field.getText()
        if len(target_text) > 20:
            target_text = target_text[:20] + "..."
        self._stat_labels["target"].setText(target_text)
        self._stat_labels["total"].setText(str(total))
        self._stat_labels["critical"].setText(str(counts.get("critical", 0)))
        self._stat_labels["high"].setText(str(counts.get("high", 0)))
        self._stat_labels["medium"].setText(str(counts.get("medium", 0)))
        self._stat_labels["low"].setText(str(counts.get("low", 0)))
        self._stat_labels["info"].setText(str(counts.get("info", 0)))
        self._status_label.setText(progress)

    def _on_scan_done(self, status):
        if self._poll_timer:
            self._poll_timer.stop()

        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Launch Scan")

        if status == "completed":
            self._status_label.setText("Scan completed - Loading findings...")
            self._status_label.setForeground(GREEN)
            loader = FindingsLoader(self)
            t = threading.Thread(target=loader.run)
            t.setDaemon(True)
            t.start()
        else:
            self._set_error("Scan failed")

    def _load_findings(self):
        try:
            data = self._api_get("/burp/scan/%d" % self._current_scan_id)
            if not data:
                return

            findings = data.get("findings", [])
            endpoints = data.get("endpoints_count", 0)
            suppressed = data.get("suppressed", 0)

            self._findings_cache = findings

            SwingUtilities.invokeLater(
                TablePopulator(self, findings, endpoints, suppressed)
            )

        except Exception as e:
            SwingUtilities.invokeLater(
                ErrorUpdater(self, "Failed to load findings: " + str(e))
            )

    def _on_category_click(self, category):
        self._active_category = category
        # Re-render with filter
        self._render_filtered_table()

    def _render_filtered_table(self):
        self._table_model.setRowCount(0)

        if self._active_category == "all":
            filtered = self._findings_cache
        else:
            filtered = [f for f in self._findings_cache if f.get("category", "general") == self._active_category]

        sorted_findings = sorted(
            filtered,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 5)
        )

        for i, f in enumerate(sorted_findings, 1):
            nuclei = "Y" if f.get("nuclei_validated") else "-"
            cat = f.get("category", "general")
            cat_label = CATEGORY_LABELS.get(cat, cat.capitalize())
            row = [
                str(i),
                f.get("severity", "").upper(),
                "%d/100" % f.get("confidence", 0),
                cat_label,
                f.get("title", ""),
                f.get("url", ""),
                f.get("check_id", ""),
                nuclei,
            ]
            self._table_model.addRow(row)

        # Update category button colors
        for key, btn in self._category_buttons.items():
            if key == self._active_category:
                btn.setBackground(ACCENT)
                btn.setForeground(Color.WHITE)
            else:
                btn.setBackground(BG_INPUT)
                btn.setForeground(TEXT_DIM)

    def _build_category_buttons(self):
        """Build dynamic category filter buttons from findings."""
        # Remove old buttons except 'all'
        self._category_panel.removeAll()
        self._category_buttons.clear()

        # "All" button
        all_btn = JButton("All (%d)" % len(self._findings_cache))
        if self._active_category == "all":
            all_btn.setBackground(ACCENT)
            all_btn.setForeground(Color.WHITE)
        else:
            all_btn.setBackground(BG_INPUT)
            all_btn.setForeground(TEXT_DIM)
        all_btn.setFont(Font("Segoe UI", Font.BOLD, 11))
        all_btn.addActionListener(CategoryClickListener(self, "all"))
        self._category_panel.add(all_btn)
        self._category_buttons["all"] = all_btn

        # Count by category
        cat_counts = {}
        for f in self._findings_cache:
            cat = f.get("category", "general")
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

        for cat in sorted(cat_counts.keys()):
            label = CATEGORY_LABELS.get(cat, cat.capitalize())
            btn_text = "%s (%d)" % (label, cat_counts[cat])
            btn = JButton(btn_text)
            if self._active_category == cat:
                btn.setBackground(ACCENT)
                btn.setForeground(Color.WHITE)
            else:
                btn.setBackground(BG_INPUT)
                btn.setForeground(TEXT_DIM)
            btn.setFont(Font("Segoe UI", Font.PLAIN, 11))
            btn.addActionListener(CategoryClickListener(self, cat))
            self._category_panel.add(btn)
            self._category_buttons[cat] = btn

        self._category_panel.revalidate()
        self._category_panel.repaint()

    def _populate_table(self, findings, endpoints, suppressed):
        self._build_category_buttons()
        self._render_filtered_table()

        self._stat_labels["endpoints"].setText(str(endpoints))
        self._stat_labels["suppressed"].setText(str(suppressed))

        msg = "Scan completed - %d findings loaded (%d suppressed)" % (len(findings), suppressed)
        self._status_label.setText(msg)
        self._status_label.setForeground(GREEN)

    def _on_finding_selected(self, event):
        if event.getValueIsAdjusting():
            return
        row = self._findings_table.getSelectedRow()
        if row < 0:
            return

        if self._active_category == "all":
            filtered = self._findings_cache
        else:
            filtered = [f for f in self._findings_cache if f.get("category", "general") == self._active_category]

        sorted_findings = sorted(
            filtered,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 5)
        )

        if row >= len(sorted_findings):
            return

        f = sorted_findings[row]

        nuclei_str = "Validated" if f.get("nuclei_validated") else "Not validated"
        cat = f.get("category", "general")
        cat_label = CATEGORY_LABELS.get(cat, cat.capitalize())
        detail = (
            "TITLE:        %s\n"
            "SEVERITY:     %s\n"
            "CONFIDENCE:   %d/100\n"
            "CATEGORY:     %s\n"
            "URL:          %s\n"
            "CHECK ID:     %s\n"
            "NUCLEI:       %s\n"
            "\n--- DESCRIPTION ---\n%s\n"
            "\n--- EVIDENCE ---\n%s\n"
            "\n--- REMEDIATION ---\n%s\n"
        ) % (
            f.get("title", ""),
            f.get("severity", "").upper(),
            f.get("confidence", 0),
            cat_label,
            f.get("url", ""),
            f.get("check_id", ""),
            nuclei_str,
            f.get("description", "N/A"),
            f.get("evidence", "N/A"),
            f.get("remediation", "N/A"),
        )
        self._detail_area.setText(detail)
        self._detail_area.setCaretPosition(0)

    def _set_error(self, msg):
        self._status_label.setText(msg)
        self._status_label.setForeground(RED)
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Launch Scan")

    # -- API Helpers --

    def _api_get(self, path):
        try:
            url = URL(self._api_base + path)
            conn = url.openConnection()
            conn.setRequestMethod("GET")
            conn.setRequestProperty("Accept", "application/json")
            conn.setConnectTimeout(5000)
            conn.setReadTimeout(10000)

            code = conn.getResponseCode()
            if code == 200:
                reader = BufferedReader(InputStreamReader(conn.getInputStream(), "UTF-8"))
                sb = []
                line = reader.readLine()
                while line is not None:
                    sb.append(line)
                    line = reader.readLine()
                reader.close()
                return json.loads("".join(sb))
            else:
                self._callbacks.printError(
                    "[Zero-Dimension] API GET %s returned %d" % (path, code)
                )
                return None
        except Exception as e:
            self._callbacks.printError("[Zero-Dimension] API GET error: " + str(e))
            return None

    def _api_post(self, path, data):
        try:
            url = URL(self._api_base + path)
            conn = url.openConnection()
            conn.setRequestMethod("POST")
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("Accept", "application/json")
            conn.setDoOutput(True)
            conn.setConnectTimeout(5000)
            conn.setReadTimeout(30000)

            body = json.dumps(data)
            writer = OutputStreamWriter(conn.getOutputStream(), "UTF-8")
            writer.write(body)
            writer.flush()
            writer.close()

            code = conn.getResponseCode()
            if code == 200:
                stream = conn.getInputStream()
            else:
                stream = conn.getErrorStream()

            reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
            sb = []
            line = reader.readLine()
            while line is not None:
                sb.append(line)
                line = reader.readLine()
            reader.close()
            return json.loads("".join(sb))
        except Exception as e:
            self._callbacks.printError("[Zero-Dimension] API POST error: " + str(e))
            return None
