"""Tarik delta byte SSH dari Go service dan lipat ke users.used_traffic.

Reuse helper yang sudah ada di app/jobs/record_usages.py:
- update_users_traffic(usage_params)  -> UPDATE users SET used_traffic += value
- touch_users_online_at(user_ids)     -> UPDATE users SET online_at (throttle 1 menit)
Keduanya menerima uid (int, PK users), bukan username — job ini memetakan
username -> id terlebih dahulu (SELECT id, username FROM users WHERE ...).
"""

from datetime import UTC, datetime as dt, timedelta as td

from sqlalchemy import select

from app import scheduler
from app.db import GetDB
from app.db.models import User
from app.jobs.record_usages import touch_users_online_at, update_users_traffic
from app.utils.logger import get_logger
from app.utils.ssh_service import fetch_ssh_usage_stats
from config import job_settings, runtime_settings

logger = get_logger("record-ssh-usages")


async def record_ssh_usages():
    stats = await fetch_ssh_usage_stats()  # {"username": delta_bytes}
    if not stats:
        return
    try:
        async with GetDB() as db:
            rows = (
                await db.execute(select(User.id, User.username).where(User.username.in_(list(stats))))
            ).all()
    except Exception:
        logger.exception("Gagal memetakan username SSH ke id user; delta statistik dibuang")
        return
    id_by_username = {username: uid for uid, username in rows}
    params = [
        {"uid": uid, "value": value}
        for username, value in stats.items()
        if value > 0 and (uid := id_by_username.get(username)) is not None
    ]
    if not params:
        return
    try:
        await update_users_traffic(params)
        await touch_users_online_at([p["uid"] for p in params])
    except Exception:
        logger.exception("Gagal menulis pemakaian SSH ke database")


if runtime_settings.role.runs_node:
    scheduler.add_job(
        record_ssh_usages,
        "interval",
        seconds=job_settings.record_ssh_usages_interval,
        start_date=dt.now(UTC) + td(seconds=10),
        coalesce=True,
        max_instances=1,
        id="record_ssh_usages",
        replace_existing=True,
    )
