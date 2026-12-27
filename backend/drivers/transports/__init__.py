"""Transportes seguros: la unica capa que habla con un equipo real."""
from .dispatch import metodo_de, run_transport  # noqa: F401
from .netconf import SafeNetconfSession  # noqa: F401
from .rest import SafeHttpClient  # noqa: F401
from .ssh import SafeSshSession  # noqa: F401
