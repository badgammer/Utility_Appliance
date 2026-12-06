#!/bin/bash
# Run as root via sudo by the web UI (see iso-build/sudoers.d/uapp-updates). Takes NO arguments; reads
# {"username": ..., "password": ...} as JSON on stdin and answers with an exit code. See
# uapp/core/stepup_helper.py. Absolute paths only: sudo gives this a clean environment.
cd /opt/uapp || exit 14
export PYTHONPATH=/opt/uapp PYTHONDONTWRITEBYTECODE=1
exec /opt/uapp/venv/bin/python -m uapp.core.stepup_helper
