"""SEC-01 — Invented people with realistic names; no real citizen/roll data.

Birth dates are fixed; ages are calculated at query time, never stored as stale
seed values. The first five references preserve the existing demo scenarios.
"""

from datetime import date


_PEOPLE = (
    ("Aarav Sharma", "1999-04-12", True),
    ("Maya Thompson", "2004-08-21", True),
    ("Oliver Bennett", "1978-11-03", True),
    ("Amelia Patel", "2001-02-14", True),
    ("Ethan Nguyen", "1996-06-30", True),
    ("Isla Wilson", "2020-05-11", True),
    ("Noah Campbell", "2014-09-17", True),
    ("Sofia Martinez", "2010-03-15", True),
    ("Lucas Chen", "2009-07-08", True),
    ("Chloe Anderson", "2008-02-19", True),
    ("Arjun Mehta", "2007-06-04", True),
    ("Grace Robinson", "2003-01-23", True),
    ("Daniel Kim", "2002-04-09", False),
    ("Zara Ahmed", "1998-12-05", True),
    ("Benjamin Carter", "1994-07-16", True),
    ("Priya Nair", "1990-10-10", True),
    ("Jack Sullivan", "1987-03-28", True),
    ("Fatima Hassan", "1982-08-02", True),
    ("William Brooks", "1975-05-20", False),
    ("Mei Tan", "1970-01-31", True),
    ("Samuel Okafor", "1967-11-14", True),
    ("Helen Morris", "1962-06-13", True),
    ("Rajesh Kapoor", "1957-02-26", True),
    ("Margaret Evans", "1950-09-07", True),
    ("George Walker", "1944-04-18", False),
)

DEMO_CITIZEN_DETAILS = {
    f"DEMO-ELECTOR-{number:03d}": (name, date.fromisoformat(birth_date), citizen)
    for number, (name, birth_date, citizen) in enumerate(_PEOPLE, 1)
}
