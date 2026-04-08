@'
from .app import app, main

__all__ = ["app", "main"]
'@ | Set-Content server\__init__.py