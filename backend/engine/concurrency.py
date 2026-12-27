"""Ejecucion concurrente de los drivers de dispositivo.

El trabajo de un driver es bloqueante (SSH, REST o NETCONF): se ejecuta en un
hilo aparte para no bloquear el bucle de eventos del servidor. El numero de
equipos simultaneos se acota con un semaforo (NETSEC_SCAN_CONCURRENCY, 8 por
defecto y 16 como tope) para no saturar la red, los threads ni la memoria.

El orden de los resultados es el mismo que el del recorrido en serie: el
escaneo concurrente produce exactamente la misma lista de snapshots y de
errores que el escaneo secuencial.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

T = TypeVar("T")

MAX_CONCURRENCY = 16


def resolve_concurrency(value: int | None = None) -> int:
    """Equipos a la vez: el valor configurado, acotado entre 1 y 16."""
    if value is None:
        from ..core.config import get_settings

        value = get_settings().scan_concurrency
    try:
        numero = int(value)
    except (TypeError, ValueError):
        numero = 1
    return max(1, min(MAX_CONCURRENCY, numero))


async def gather_blocking[T](jobs: Sequence[Callable[[], T]], limit: int | None = None) -> list[T]:
    """Ejecuta trabajos bloqueantes en paralelo con un tope de simultaneidad.

    Cada trabajo se ejecuta en un hilo (asyncio.to_thread) para que el bucle de
    eventos siga respondiendo mientras los drivers trabajan contra la red.
    """
    if not jobs:
        return []
    semaforo = asyncio.Semaphore(resolve_concurrency(limit))

    async def _uno(job: Callable[[], T]) -> T:
        async with semaforo:
            return await asyncio.to_thread(job)

    return list(await asyncio.gather(*(_uno(job) for job in jobs)))


def run_coroutine[T](coro: Coroutine[Any, Any, T]) -> T:
    """Ejecuta una corrutina desde codigo sincrono sin anidar bucles de eventos.

    - Sin bucle activo (hilo de trabajo, script, test): se usa asyncio.run.
    - Con bucle activo (por ejemplo el lifespan de FastAPI): la corrutina se
      ejecuta en un hilo propio con su propio bucle, nunca anidada.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsec-scan") as pool:
        return pool.submit(asyncio.run, coro).result()
