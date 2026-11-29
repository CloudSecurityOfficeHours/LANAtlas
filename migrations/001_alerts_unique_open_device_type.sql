BEGIN;

-- Resolve duplicate open alerts (keep the oldest per device/type),
-- otherwise the unique index below cannot be created.
UPDATE alerts
SET alert_status = 'resolved', resolved_at = NOW()
WHERE id IN (
    SELECT id FROM (
        SELECT id, ROW_NUMBER() OVER (
                   PARTITION BY device_id, alert_type_id
                   ORDER BY created_at, id) AS rn
        FROM alerts
        WHERE resolved_at IS NULL AND device_id IS NOT NULL
    ) d WHERE d.rn > 1
);

-- Required by the ON CONFLICT target in repositories/alerts.py create().
CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_open_device_type
    ON alerts (device_id, alert_type_id)
    WHERE resolved_at IS NULL AND device_id IS NOT NULL;

COMMIT;
