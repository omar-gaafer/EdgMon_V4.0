import sqlite3
from contextlib import closing


DB_SYSTEM = "system_metrics.db"
DB_AGENT = "agent_metrics.db"

def init_db():
    with closing(sqlite3.connect(DB_SYSTEM)) as conn, conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS metrics (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts  DATETIME DEFAULT CURRENT_TIMESTAMP,
                   cpu REAL, ram REAL, disk REAL,
                   gpu_temp REAL,
                   net_sent REAL,
                   net_recv REAL,
                   packets_sent REAL,
                   packets_recv REAL
               )"""
        )
        try:
            conn.execute("ALTER TABLE metrics ADD COLUMN net_sent REAL")
            conn.execute("ALTER TABLE metrics ADD COLUMN net_recv REAL")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE metrics ADD COLUMN packets_sent REAL")
            conn.execute("ALTER TABLE metrics ADD COLUMN packets_recv REAL")
        except sqlite3.OperationalError:
            pass

    with closing(sqlite3.connect(DB_AGENT)) as conn, conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS attacks (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                   type TEXT,
                   severity TEXT,
                   source_ip TEXT,
                   destination_ip TEXT,
                   packets INTEGER,
                   bytes INTEGER,
                   confidence REAL
               )"""
        )
        try:
            conn.execute("ALTER TABLE attacks ADD COLUMN confidence REAL")
        except sqlite3.OperationalError:
            pass
            
        conn.execute("CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp)")

def log_attack(attack_type, severity, source_ip, destination_ip, packets, bytes, confidence=0.0):
    with closing(sqlite3.connect(DB_AGENT)) as conn, conn:
        # Duplicate Prevention within last 5 seconds
        cur = conn.execute(
            """SELECT id FROM attacks 
               WHERE type=? AND severity=? AND source_ip=? AND destination_ip=?
               AND timestamp >= datetime('now', '-5 seconds')
               LIMIT 1""",
            (attack_type, severity, source_ip, destination_ip)
        )
        if cur.fetchone():
            return # Skip duplicate
            
        conn.execute(
            "INSERT INTO attacks (type, severity, source_ip, destination_ip, packets, bytes, confidence) VALUES (?,?,?,?,?,?,?)",
            (attack_type, severity, source_ip, destination_ip, packets, bytes, confidence),
        )

def get_recent_attacks(limit=50):
    with closing(sqlite3.connect(DB_AGENT)) as conn, conn:
        cur = conn.execute("SELECT * FROM attacks ORDER BY timestamp DESC LIMIT ?", (limit,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

def export_attacks_csv():
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Timestamp", "Attack Type", "Severity", "Source IP", "Destination IP", "Packets", "Bytes", "Confidence"])
    
    with closing(sqlite3.connect(DB_AGENT)) as conn, conn:
        cur = conn.execute("SELECT id, timestamp, type, severity, source_ip, destination_ip, packets, bytes, confidence FROM attacks ORDER BY timestamp DESC")
        for row in cur.fetchall():
            writer.writerow(row)
            
    return output.getvalue()

def export_excel_report():
    """Generate a multi-sheet Excel workbook (in-memory bytes) with Agent Metrics and System Metrics."""
    import io
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

    wb = Workbook()

    # ── Shared styling ──────────────────────────────────────────────
    header_font = Font(name="Calibri", bold=True, color="FFFFFF", size=11)
    header_fill = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
    header_alignment = Alignment(horizontal="center", vertical="center")
    thin_border = Border(
        left=Side(style="thin", color="D9D9D9"),
        right=Side(style="thin", color="D9D9D9"),
        top=Side(style="thin", color="D9D9D9"),
        bottom=Side(style="thin", color="D9D9D9"),
    )
    alt_fill = PatternFill(start_color="F2F7FB", end_color="F2F7FB", fill_type="solid")

    def _style_sheet(ws, headers, rows):
        """Write headers + rows, apply formatting, auto-fit column widths."""
        # Headers
        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = header_alignment
            cell.border = thin_border

        # Data rows (or placeholder)
        if rows:
            for row_idx, row_data in enumerate(rows, 2):
                for col_idx, value in enumerate(row_data, 1):
                    cell = ws.cell(row=row_idx, column=col_idx, value=value)
                    cell.border = thin_border
                    cell.alignment = Alignment(horizontal="center")
                    if row_idx % 2 == 0:
                        cell.fill = alt_fill
        else:
            cell = ws.cell(row=2, column=1, value="No data recorded yet.")
            cell.font = Font(italic=True, color="888888")

        # Auto-fit column widths
        for col_idx in range(1, len(headers) + 1):
            max_len = len(str(headers[col_idx - 1]))
            for row in ws.iter_rows(min_row=2, min_col=col_idx, max_col=col_idx):
                for cell in row:
                    if cell.value:
                        max_len = max(max_len, len(str(cell.value)))
            ws.column_dimensions[ws.cell(row=1, column=col_idx).column_letter].width = min(max_len + 4, 40)

        # Freeze header row
        ws.freeze_panes = "A2"

    # ── Sheet 1: Agent Metrics ──────────────────────────────────────
    ws_agent = wb.active
    ws_agent.title = "Agent Metrics"
    agent_headers = ["ID", "Timestamp", "Attack Type", "Severity", "Source IP", "Destination IP", "Packets", "Bytes", "Confidence"]
    with closing(sqlite3.connect(DB_AGENT)) as conn:
        cur = conn.execute(
            "SELECT id, timestamp, type, severity, source_ip, destination_ip, packets, bytes, confidence "
            "FROM attacks ORDER BY timestamp DESC"
        )
        agent_rows = cur.fetchall()
    _style_sheet(ws_agent, agent_headers, agent_rows)

    # ── Sheet 2: System Metrics ─────────────────────────────────────
    ws_system = wb.create_sheet(title="System Metrics")
    system_headers = [
        "ID", "Timestamp", "CPU (%)", "RAM (%)", "Disk (%)",
        "Temperature (°C)", "Net Sent (bytes)", "Net Recv (bytes)",
        "Packets Sent", "Packets Recv",
    ]
    with closing(sqlite3.connect(DB_SYSTEM)) as conn:
        cur = conn.execute(
            "SELECT id, ts, cpu, ram, disk, gpu_temp, net_sent, net_recv, packets_sent, packets_recv "
            "FROM metrics ORDER BY ts DESC"
        )
        system_rows = cur.fetchall()
    _style_sheet(ws_system, system_headers, system_rows)

    # ── Save to BytesIO ─────────────────────────────────────────────
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf

def insert_row(cpu, ram, disk, gpu_temp, net_sent=0, net_recv=0, packets_sent=0, packets_recv=0):
    with closing(sqlite3.connect(DB_SYSTEM)) as conn, conn:
        conn.execute(
            "INSERT INTO metrics (cpu,ram,disk,gpu_temp,net_sent,net_recv,packets_sent,packets_recv) VALUES (?,?,?,?,?,?,?,?)",
            (cpu, ram, disk, gpu_temp, net_sent, net_recv, packets_sent, packets_recv),
        )

def query_rows(since=None, limit=1000):
    sql = "SELECT * FROM metrics"
    params = ()
    if since:
        sql += " WHERE ts >= ?"
        params = (since,)
    sql += " ORDER BY ts DESC LIMIT ?"
    params += (limit,)
    with closing(sqlite3.connect(DB_SYSTEM)) as conn, conn:
        cur = conn.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
