# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""PADAM — постоянная память для ИИ-ассистентов.

Три уровня: буфер эпизодов, семантическая память, неизменяемый якорь.
NOCTURNE — цикл консолидации между уровнями.
"""
__version__ = "0.9.5"

from .memory import Memory, Record          # noqa: F401
from .nocturne import Nocturne              # noqa: F401
from .store import Store                    # noqa: F401
