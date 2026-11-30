"""Worker for missing device alerts."""

# The alerts repository is planned in LanAtlasv5/docs/structure-new.md.
# pylint: disable-next=no-name-in-module
from repositories import alerts as alert_repo  # type: ignore[attr-defined]
from repositories import devices as device_repo
from sqlalchemy.engine import Connection


def check_missing_devices(db: Connection) -> int:
    """Open a missing_device alert for each overdue device that lacks one.

    Returns the number of alerts created. The caller owns the transaction.
    """
    created = 0
    for device in device_repo.find_overdue(db, business_hours_only=True):
        if alert_repo.has_open_alert(db, device["id"], "missing_device"):
            continue
        alert_repo.create(
            db,
            organization_id=device["organization_id"],
            site_id=device["site_id"],
            device_id=device["id"],
            alert_type_name="missing_device",
            alert_message=(
                f"Device {device['id']} has not been seen since {device['last_seen']}"
            ),
            severity="high",
        )
        created += 1
    return created
