from slowapi import Limiter
from slowapi.util import get_remote_address

# This centralizes the limiter instance.
# Both main.py and any endpoint routers can now import this single instance
# without creating circular dependencies.
limiter = Limiter(key_func=get_remote_address)