# BENCHMARKS - NetSec Atlas

Tiempos medidos con `scripts/benchmark.py`. Sirven para dimensionar el
despliegue en un servidor: cuanto cuesta recorrer la red y que aporta la
concurrencia frente a un recorrido en serie.

Ultima medicion: 2026-12-26T17:46:41+00:00

| Escenario | Equipos | Comandos | Total (s) | ms/equipo | ms/comando | ms/equipo (recoleccion) |
|---|---|---|---|---|---|---|
| simulado, latencia 0.00 s/comando, concurrencia 8 | 9 | 36 | 0.09 | 10 | 2.5 | 3 |
| simulado, latencia 0.40 s/comando, concurrencia 8 | 9 | 36 | 3.27 | 363 | 90.8 | 357 |
| simulado, latencia 0.40 s/comando, concurrencia 1 | 9 | 36 | 14.48 | 1609 | 402.3 | 1603 |

## Como reproducirlo

~~~
.venv/Scripts/python scripts/benchmark.py --write
.venv/Scripts/python scripts/benchmark.py --scale 50 --latency 0.4 --concurrency 8 --write
~~~

La latencia simulada es el coste de un viaje de ida y vuelta por cada
comando de solo lectura. El escenario con concurrencia 1 es el recorrido
en serie: la diferencia con concurrencia 8 es el factor que aporta el
escaneo concurrente.
