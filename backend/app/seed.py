from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AttackTechnique, Permission, Role, RolePermission

PERMISSIONS = {
    "dashboards.view": "View dashboards",
    "intel.search": "Search intelligence",
    "indicators.enrich_tag": "Enrich and tag indicators",
    "alerts.manage": "Manage alerts",
    "incidents.manage": "Manage incidents and timelines",
    "hunts.create_export": "Create saved hunts and export",
    "reports.generate": "Generate reports",
    "feeds.configure": "Configure feeds and integrations",
    "users.manage": "Manage users and roles",
    "audit.view": "View audit log",
}

ROLES = {
    "administrator": ("Full control", list(PERMISSIONS)),
    "security_engineer": (
        "Configures feeds and integrations, monitors platform health",
        ["dashboards.view", "intel.search", "feeds.configure", "reports.generate"],
    ),
    "incident_responder": (
        "Manages incidents, timelines and alerts",
        ["dashboards.view", "intel.search", "indicators.enrich_tag",
         "alerts.manage", "incidents.manage", "reports.generate"],
    ),
    "threat_hunter": (
        "Read and search across intelligence, saved hunts and exports",
        ["dashboards.view", "intel.search", "indicators.enrich_tag",
         "hunts.create_export", "reports.generate"],
    ),
    "soc_analyst": (
        "Triages alerts, enriches and tags indicators",
        ["dashboards.view", "intel.search", "indicators.enrich_tag", "alerts.manage"],
    ),
    "executive": (
        "Read-only executive dashboards and reports",
        ["dashboards.view", "reports.generate"],
    ),
}


def seed_roles_and_permissions(db: Session) -> None:
    perms = {p.code: p for p in db.scalars(select(Permission))}
    for code, description in PERMISSIONS.items():
        if code not in perms:
            perms[code] = Permission(code=code, description=description)
            db.add(perms[code])
    db.flush()

    roles = {r.name: r for r in db.scalars(select(Role))}
    for name, (description, codes) in ROLES.items():
        role = roles.get(name)
        if role is None:
            role = Role(name=name, description=description)
            db.add(role)
            db.flush()
        granted = set(
            db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id == role.id))
        )
        for code in codes:
            if perms[code].id not in granted:
                db.add(RolePermission(role_id=role.id, permission_id=perms[code].id))
    db.commit()


def permissions_for_role(db: Session, role_name: str) -> set[str]:
    stmt = (
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(Role, Role.id == RolePermission.role_id)
        .where(Role.name == role_name)
    )
    return set(db.scalars(stmt))

ATTACK_TECHNIQUES = [
    ("T1566", "Phishing", "Initial Access"),
    ("T1078", "Valid Accounts", "Initial Access"),
    ("T1059", "Command and Scripting Interpreter", "Execution"),
    ("T1071", "Application Layer Protocol", "Command and Control"),
    ("T1105", "Ingress Tool Transfer", "Command and Control"),
    ("T1110", "Brute Force", "Credential Access"),
    ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    ("T1486", "Data Encrypted for Impact", "Impact"),
]


def seed_attack_techniques(db: Session) -> None:
    existing = set(db.scalars(select(AttackTechnique.technique_id)))
    for technique_id, name, tactic in ATTACK_TECHNIQUES:
        if technique_id not in existing:
            db.add(AttackTechnique(technique_id=technique_id, name=name, tactic=tactic))
    db.commit()



if __name__ == "__main__":
    from app.database import SessionLocal
    from app.feeds.catalog import MOCK_FEEDS, seed_feeds

    with SessionLocal() as session:
        seed_roles_and_permissions(session)
        seed_feeds(session)
        seed_attack_techniques(session)
        session.commit()
        print(f"Seeded {len(ROLES)} roles, {len(PERMISSIONS)} permissions, {len(MOCK_FEEDS)} feeds and {len(ATTACK_TECHNIQUES)} ATT&CK techniques.")