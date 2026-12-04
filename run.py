import logging
import sys
from os_ken.base.app_manager import AppManager

root = logging.getLogger()
root.setLevel(logging.INFO)
if not any(isinstance(h, logging.StreamHandler) and h.stream is sys.stdout for h in root.handlers):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)

AppManager.run_apps(["ryu.ryu_app"])
