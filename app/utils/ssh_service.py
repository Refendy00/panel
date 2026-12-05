import httpx

from app.utils.logger import get_logger
from config import ssh_service_settings

logger = get_logger("ssh-service")

_secret_warning_logged = False


def _check_secret() -> bool:
    """Return True when the SSH service is configured; warn once when it is not."""
    global _secret_warning_logged
    if ssh_service_settings.api_secret:
        return True
    if not _secret_warning_logged:
        _secret_warning_logged = True
        logger.warning(
            "SSH service secret is not configured (SSH_SERVICE_SECRET is empty); "
            "SSH kick/stats calls are disabled"
        )
    return False


async def kick_ssh_user(username: str) -> None:
    """Best-effort: ask the Go SSH service to close all sessions of a user.

    Kegagalan kick TIDAK BOLEH menggagalkan operasi panel: log warning dan
    lanjutkan; sesi akan mati sendiri saat auth berikutnya ditolak (status
    sudah tidak active di DB).
    """
    if not _check_secret():
        return
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.post(
                f"{ssh_service_settings.api_url}/kick",
                params={"username": username},
                headers={"X-SSH-Service-Secret": ssh_service_settings.api_secret},
            )
        if response.status_code >= 400:
            logger.warning("Gagal kick SSH user %s: HTTP %s", username, response.status_code)
    except Exception:
        logger.warning("Gagal kick SSH user %s", username)


async def fetch_ssh_usage_stats() -> dict[str, int]:
    """GET /stats -> {"username": delta_bytes}. Dipakai job record_ssh_usages."""
    if not _check_secret():
        return {}
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(
                f"{ssh_service_settings.api_url}/stats",
                headers={"X-SSH-Service-Secret": ssh_service_settings.api_secret},
            )
        if response.status_code >= 400:
            logger.warning("Gagal mengambil statistik SSH: HTTP %s", response.status_code)
            return {}
        stats = response.json()
    except Exception:
        logger.warning("Gagal mengambil statistik SSH")
        return {}
    if not isinstance(stats, dict):
        logger.warning("Statistik SSH bukan object JSON, diabaikan")
        return {}
    result: dict[str, int] = {}
    for username, value in stats.items():
        try:
            result[str(username)] = int(value)
        except (TypeError, ValueError):
            logger.warning("Statistik SSH tidak valid untuk user %s, diabaikan", username)
    return result
