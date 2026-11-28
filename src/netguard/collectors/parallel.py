"""Parallel collection with per-device error isolation."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..models import CollectResult, CollectStatus, Credentials, Device
from ..settings import CredentialError
from . import get_collector
from .base import AuthError, CollectorError, CollectTimeout, DeviceUnreachable

logger = logging.getLogger(__name__)

CredFn = Callable[[Device], Credentials]


def _collect_one(device: Device, creds_fn: CredFn) -> CollectResult:
    """Collect one device, converting every failure into a CollectResult."""
    start = time.monotonic()

    def done(status: CollectStatus, **kw: object) -> CollectResult:
        return CollectResult(
            device=device.name,
            status=status,
            duration_s=round(time.monotonic() - start, 2),
            **kw,  # type: ignore[arg-type]
        )

    try:
        creds = creds_fn(device)
        config = get_collector(device.vendor).collect(device, creds)
        return done(CollectStatus.OK, config=config)
    except CredentialError as exc:
        return done(CollectStatus.ERROR, error=str(exc))
    except AuthError as exc:
        return done(CollectStatus.AUTH_FAILED, error=str(exc))
    except CollectTimeout as exc:
        return done(CollectStatus.TIMEOUT, error=str(exc))
    except DeviceUnreachable as exc:
        return done(CollectStatus.UNREACHABLE, error=str(exc))
    except CollectorError as exc:
        return done(CollectStatus.ERROR, error=str(exc))
    except Exception as exc:  # never let one device kill the run
        logger.exception("unexpected failure collecting %s", device.name)
        return done(CollectStatus.ERROR, error=f"unexpected: {exc}")


def collect_all(
    devices: list[Device], creds_fn: CredFn, workers: int = 10
) -> list[CollectResult]:
    """Collect many devices concurrently. One device's failure never stops the rest."""
    if not devices:
        return []
    results: list[CollectResult] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as pool:
        futures = [pool.submit(_collect_one, d, creds_fn) for d in devices]
        for future in as_completed(futures):
            result = future.result()
            if result.status is not CollectStatus.OK:
                logger.warning("collect %s: %s (%s)", result.device, result.status, result.error)
            results.append(result)
    return sorted(results, key=lambda r: r.device)
