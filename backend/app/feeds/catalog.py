from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Feed
MOCK_FEEDS = [
    {"name": "mock-otx-pulses", "transport": "mock_json", "url": "mock_otx_pulses.json", "schedule_minutes": 60},
    {"name": "mock-abuse-ip", "transport": "mock_csv", "url": "mock_abuse_ip.csv", "schedule_minutes": 30},
    {"name": "mock-urlhaus", "transport": "mock_csv", "url": "mock_urlhaus.csv", "schedule_minutes": 15},
    {"name": "mock-malwarebazaar", "transport": "mock_json", "url": "mock_malwarebazaar.json", "schedule_minutes": 60},
    {"name": "mock-feodo-c2", "transport": "mock_csv", "url": "mock_feodo_c2.csv", "schedule_minutes": 120},
    {"name": "mock-threatfox", "transport": "mock_json", "url": "mock_threatfox.json", "schedule_minutes": 30},
    {"name": "mock-stix-bundle", "transport": "mock_stix", "url": "mock_stix_bundle.json", "schedule_minutes": 90},
]
def seed_feeds(db: Session) -> None:
    existing = set(db.scalars(select(Feed.name)))
    for definition in MOCK_FEEDS:
        if definition["name"] not in existing:
            db.add(Feed(**definition))
    db.flush()