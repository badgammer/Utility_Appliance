"""Utility Appliance (uapp): a small Linux appliance core that hosts installable plugins."""

__version__ = "0.1.0"
# Bumped only when the plugin contract (manifest schema / lifecycle / ctx services) changes
# incompatibly. A plugin manifest declares the api_version it was written against.
PLUGIN_API_VERSION = 1
