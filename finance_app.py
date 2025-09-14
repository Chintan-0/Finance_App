import os
import sys
import sqlite3
import hashlib
import uuid
import shutil
import datetime
from getpass import getpass
from typing import Optional, Dict, Any, List, Tuple

DB_FILENAME = "finance_app.db"

# Database helpers & schema

def get_connection(db_path: str = DB_FILENAME) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_db(conn: sqlite3.Connection):
    cur = conn.cursor()
    # Users table with salt and hashed password
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """)
    # Transactions table: positive amount for income, negative for expense (or use type)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        type TEXT CHECK(type IN ('income','expense')) NOT NULL,
        amount REAL NOT NULL,
        category TEXT NOT NULL,
        note TEXT,
        date TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    """)
    # Budgets per user per month+year+category
    cur.execute("""
    CREATE TABLE IF NOT EXISTS budgets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        year INTEGER NOT NULL,
        month INTEGER NOT NULL,
        category TEXT NOT NULL,
        amount REAL NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (user_id, year, month, category),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    """)
    conn.commit()



# Security: password utils

def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """Return (hash, salt). salt is hex string."""
    if salt is None:
        salt = uuid.uuid4().hex
    hashed = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return hashed, salt



# User management

def register_user(conn: sqlite3.Connection, username: str, password: str) -> Tuple[bool, str]:
    cur = conn.cursor()
    created_at = datetime.datetime.utcnow().isoformat()
    try:
        pwd_hash, salt = hash_password(password)
        cur.execute("INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?)",
                    (username, pwd_hash, salt, created_at))
        conn.commit()
        return True, "User registered successfully."
    except sqlite3.IntegrityError:
        return False, "Username already exists."


def authenticate_user(conn: sqlite3.Connection, username: str, password: str) -> Optional[sqlite3.Row]:
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if not row:
        return None
    stored_hash = row["password_hash"]
    salt = row["salt"]
    pwd_hash, _ = hash_password(password, salt)
    if pwd_hash == stored_hash:
        return row
    return None



# Transaction functions

def add_transaction(conn: sqlite3.Connection, user_id: int, tx_type: str, amount: float, category: str,
                    note: Optional[str], date: Optional[str] = None) -> int:
    if tx_type not in ("income", "expense"):
        raise ValueError("type must be 'income' or 'expense'")
    date = date or datetime.date.today().isoformat()
    created_at = datetime.datetime.utcnow().isoformat()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO transactions (user_id, type, amount, category, note, date, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, tx_type, amount, category, note, date, created_at)
    )
    conn.commit()
    return cur.lastrowid


def update_transaction(conn: sqlite3.Connection, transaction_id: int, user_id: int, **fields) -> bool:
    allowed = {"type", "amount", "category", "note", "date"}
    updates = []
    values = []
    for k, v in fields.items():
        if k in allowed:
            updates.append(f"{k} = ?")
            values.append(v)
    if not updates:
        return False
    values.extend([transaction_id, user_id])
    cur = conn.cursor()
    cur.execute(f"UPDATE transactions SET {', '.join(updates)} WHERE id = ? AND user_id = ?", values)
    conn.commit()
    return cur.rowcount > 0


def delete_transaction(conn: sqlite3.Connection, transaction_id: int, user_id: int) -> bool:
    cur = conn.cursor()
    cur.execute("DELETE FROM transactions WHERE id = ? AND user_id = ?", (transaction_id, user_id))
    conn.commit()
    return cur.rowcount > 0


def list_transactions(conn: sqlite3.Connection, user_id: int, limit: int = 100) -> List[sqlite3.Row]:
    cur = conn.cursor()
    cur.execute("SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC, created_at DESC LIMIT ?",
                (user_id, limit))
    return cur.fetchall()



# Budgets

def set_budget(conn: sqlite3.Connection, user_id: int, year: int, month: int, category: str, amount: float) -> bool:
    cur = conn.cursor()
    created_at = datetime.datetime.utcnow().isoformat()
    try:
        cur.execute("""
        INSERT INTO budgets (user_id, year, month, category, amount, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, year, month, category) DO UPDATE SET amount = excluded.amount, created_at = excluded.created_at
        """, (user_id, year, month, category, amount, created_at))
        conn.commit()
        return True
    except Exception:
        return False


def get_budget(conn: sqlite3.Connection, user_id: int, year: int, month: int, category: str) -> Optional[sqlite3.Row]:
    cur = conn.cursor()
    cur.execute("SELECT * FROM budgets WHERE user_id = ? AND year = ? AND month = ? AND category = ?",
                (user_id, year, month, category))
    return cur.fetchone()


def budgets_for_month(conn: sqlite3.Connection, user_id: int, year: int, month: int) -> List[sqlite3.Row]:
    cur = conn.cursor()
    cur.execute("SELECT * FROM budgets WHERE user_id = ? AND year = ? AND month = ?", (user_id, year, month))
    return cur.fetchall()



# Reporting

def _sum_transactions(conn: sqlite3.Connection, user_id: int, year: int, month: Optional[int] = None) -> Dict[str, Any]:
    cur = conn.cursor()
    if month:
        start = datetime.date(year, month, 1)
        if month == 12:
            end = datetime.date(year + 1, 1, 1)
        else:
            end = datetime.date(year, month + 1, 1)
        cur.execute("""
            SELECT type, SUM(amount) as total
            FROM transactions
            WHERE user_id = ? AND date >= ? AND date < ?
            GROUP BY type
        """, (user_id, start.isoformat(), end.isoformat()))
    else:
        start = datetime.date(year, 1, 1)
        end = datetime.date(year + 1, 1, 1)
        cur.execute("""
            SELECT type, SUM(amount) as total
            FROM transactions
            WHERE user_id = ? AND date >= ? AND date < ?
            GROUP BY type
        """, (user_id, start.isoformat(), end.isoformat()))
    rows = cur.fetchall()
    totals = {"income": 0.0, "expense": 0.0}
    for r in rows:
        if r["type"] == "income":
            totals["income"] = r["total"] or 0.0
        elif r["type"] == "expense":
            totals["expense"] = r["total"] or 0.0
    totals["savings"] = totals["income"] - totals["expense"]
    return totals


def monthly_report(conn: sqlite3.Connection, user_id: int, year: int, month: int) -> Dict[str, Any]:
    totals = _sum_transactions(conn, user_id, year, month)
    # category breakdown
    cur = conn.cursor()
    start = datetime.date(year, month, 1)
    end = start.replace(day=28) + datetime.timedelta(days=4)  # guaranteed to be next month
    end = end.replace(day=1)
    cur.execute("""
        SELECT category, type, SUM(amount) as total
        FROM transactions
        WHERE user_id = ? AND date >= ? AND date < ?
        GROUP BY category, type
    """, (user_id, start.isoformat(), end.isoformat()))
    rows = cur.fetchall()
    cat = {}
    for r in rows:
        c = r["category"]
        cat.setdefault(c, {"income": 0.0, "expense": 0.0})
        cat[c][r["type"]] = r["total"] or 0.0
    return {"year": year, "month": month, "totals": totals, "by_category": cat}


def yearly_report(conn: sqlite3.Connection, user_id: int, year: int) -> Dict[str, Any]:
    totals = _sum_transactions(conn, user_id, year, None)
    # monthly breakdown
    cur = conn.cursor()
    cur.execute("""
        SELECT substr(date,1,7) as ym, type, SUM(amount) as total
        FROM transactions
        WHERE user_id = ? AND date >= ? AND date < ?
        GROUP BY ym, type
        ORDER BY ym
    """, (user_id, f"{year}-01-01", f"{year+1}-01-01"))
    rows = cur.fetchall()
    months = {}
    for r in rows:
        ym = r["ym"]
        months.setdefault(ym, {"income": 0.0, "expense": 0.0})
        months[ym][r["type"]] = r["total"] or 0.0
    return {"year": year, "totals": totals, "monthly": months}



# Budget check and notify

def check_budget_and_notify(conn: sqlite3.Connection, user_id: int, tx_date: str, category: str) -> Optional[str]:
    # when a transaction is added, check budget for that category-month and alert if exceeded
    d = datetime.date.fromisoformat(tx_date)
    year, month = d.year, d.month
    budget_row = get_budget(conn, user_id, year, month, category)
    if not budget_row:
        return None
    # sum expenses for that category in that month
    cur = conn.cursor()
    start = datetime.date(year, month, 1)
    if month == 12:
        end = datetime.date(year + 1, 1, 1)
    else:
        end = datetime.date(year, month + 1, 1)
    cur.execute("""
        SELECT SUM(amount) as total
        FROM transactions
        WHERE user_id = ? AND category = ? AND type = 'expense' AND date >= ? AND date < ?
    """, (user_id, category, start.isoformat(), end.isoformat()))
    row = cur.fetchone()
    total_spent = row["total"] or 0.0
    if total_spent > budget_row["amount"]:
        return f"Budget exceeded for {category} for {year}-{month:02d}: spent {total_spent:.2f} > budget {budget_row['amount']:.2f}"
    return None



# Backup & Restore

def backup_db(db_path: str = DB_FILENAME, backup_path: Optional[str] = None) -> str:
    if backup_path is None:
        backup_path = f"{db_path}.backup.{datetime.datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    shutil.copyfile(db_path, backup_path)
    return backup_path


def restore_db(backup_path: str, db_path: str = DB_FILENAME) -> bool:
    if not os.path.exists(backup_path):
        return False
    shutil.copyfile(backup_path, db_path)
    return True



# CLI / Menu UI

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def prompt_float(prompt_text: str) -> float:
    while True:
        try:
            val = float(input(prompt_text).strip())
            return val
        except ValueError:
            print("Please enter a valid number.")


def prompt_date(prompt_text: str) -> str:
    while True:
        s = input(prompt_text + " [YYYY-MM-DD] (enter for today): ").strip()
        if s == "":
            return datetime.date.today().isoformat()
        try:
            datetime.date.fromisoformat(s)
            return s
        except ValueError:
            print("Invalid date format.")


def main_menu():
    conn = get_connection()
    initialize_db(conn)
    user = None
    user_row = None

    while True:
        clear_screen()
        print("=== Personal Finance Manager ===")
        if not user:
            print("1) Register")
            print("2) Login")
            print("0) Exit")
            choice = input("Choose: ").strip()
            if choice == "1":
                username = input("Choose a username: ").strip()
                password = getpass("Choose a password: ").strip()
                ok, msg = register_user(conn, username, password)
                print(msg)
                input("Enter to continue...")
            elif choice == "2":
                username = input("Username: ").strip()
                password = getpass("Password: ").strip()
                user_row = authenticate_user(conn, username, password)
                if user_row:
                    user = {"id": user_row["id"], "username": user_row["username"]}
                    print(f"Welcome, {user['username']}!")
                else:
                    print("Invalid credentials.")
                input("Enter to continue...")
            elif choice == "0":
                print("Bye!")
                break
            else:
                print("Invalid choice.")
                input("Enter to continue...")
        else:
            print(f"Logged in as: {user['username']}")
            print("1) Add transaction (income/expense)")
            print("2) Update transaction")
            print("3) Delete transaction")
            print("4) List recent transactions")
            print("5) Set budget for category (monthly)")
            print("6) View budgets this month")
            print("7) Monthly report")
            print("8) Yearly report")
            print("9) Backup DB")
            print("10) Restore DB from backup")
            print("11) Logout")
            print("0) Exit")
            choice = input("Choose: ").strip()
            if choice == "1":
                tx_type = input("Type [income/expense]: ").strip().lower()
                if tx_type not in ("income", "expense"):
                    print("Invalid type.")
                    input("Enter to continue...")
                    continue
                amount = prompt_float("Amount: ")
                category = input("Category (e.g., Food, Rent, Salary): ").strip()
                note = input("Note (optional): ").strip()
                date = prompt_date("Date")
                tx_id = add_transaction(conn, user["id"], tx_type, amount, category, note or None, date)
                msg = check_budget_and_notify(conn, user["id"], date, category)
                print(f"Transaction saved with id {tx_id}.")
                if msg:
                    print("!!! Budget alert:", msg)
                input("Enter to continue...")
            elif choice == "2":
                t_id = int(input("Transaction id to update: ").strip())
                print("Enter fields to change (leave blank to skip).")
                t_type = input("Type [income/expense]: ").strip()
                amt = input("Amount: ").strip()
                cat = input("Category: ").strip()
                note = input("Note: ").strip()
                date = input("Date [YYYY-MM-DD]: ").strip()
                fields = {}
                if t_type:
                    fields["type"] = t_type
                if amt:
                    fields["amount"] = float(amt)
                if cat:
                    fields["category"] = cat
                if note:
                    fields["note"] = note
                if date:
                    fields["date"] = date
                ok = update_transaction(conn, t_id, user["id"], **fields)
                print("Updated." if ok else "Failed to update (check id).")
                input("Enter to continue...")
            elif choice == "3":
                t_id = int(input("Transaction id to delete: ").strip())
                ok = delete_transaction(conn, t_id, user["id"])
                print("Deleted." if ok else "Failed to delete (check id).")
                input("Enter to continue...")
            elif choice == "4":
                rows = list_transactions(conn, user["id"], limit=50)
                print(f"Showing {len(rows)} most recent transactions:")
                for r in rows:
                    print(f"ID:{r['id']} [{r['date']}] {r['type']} {r['amount']:.2f} - {r['category']} - {r['note'] or ''}")
                input("Enter to continue...")
            elif choice == "5":
                year = int(input("Year (e.g., 2025): ").strip())
                month = int(input("Month (1-12): ").strip())
                category = input("Category name: ").strip()
                amount = prompt_float("Budget amount (month): ")
                ok = set_budget(conn, user["id"], year, month, category, amount)
                print("Budget set." if ok else "Failed to set budget.")
                input("Enter to continue...")
            elif choice == "6":
                today = datetime.date.today()
                rows = budgets_for_month(conn, user["id"], today.year, today.month)
                if not rows:
                    print("No budgets set for this month.")
                else:
                    for r in rows:
                        print(f"{r['category']}: {r['amount']:.2f}")
                input("Enter to continue...")
            elif choice == "7":
                year = int(input("Year (e.g., 2025): ").strip())
                month = int(input("Month (1-12): ").strip())
                rep = monthly_report(conn, user["id"], year, month)
                print("Monthly report for", f"{year}-{month:02d}")
                print("Total income:", rep["totals"]["income"])
                print("Total expense:", rep["totals"]["expense"])
                print("Savings:", rep["totals"]["savings"])
                print("By category:")
                for c, v in rep["by_category"].items():
                    print(f"  {c}: income {v['income']:.2f}, expense {v['expense']:.2f}")
                input("Enter to continue...")
            elif choice == "8":
                year = int(input("Year (e.g., 2025): ").strip())
                rep = yearly_report(conn, user["id"], year)
                print("Yearly report for", year)
                print("Totals:", rep["totals"])
                print("Monthly breakdown (YYYY-MM):")
                for ym, v in rep["monthly"].items():
                    print(f"  {ym}: income {v['income']:.2f}, expense {v['expense']:.2f}")
                input("Enter to continue...")
            elif choice == "9":
                backup_path = backup_db()
                print("Backup created at:", backup_path)
                input("Enter to continue...")
            elif choice == "10":
                path = input("Path to backup file to restore from: ").strip()
                ok = restore_db(path)
                print("Restore successful." if ok else "Restore failed (file not found).")
                if ok:
                    # Reconnect to new restored DB
                    conn.close()
                    conn = get_connection()
                    initialize_db(conn)
                    print("Database restored and reloaded.")
                input("Enter to continue...")
            elif choice == "11":
                user = None
                user_row = None
            elif choice == "0":
                print("Bye!")
                break
            else:
                print("Invalid option.")
                input("Enter to continue...")


if __name__ == "__main__":
    main_menu()
