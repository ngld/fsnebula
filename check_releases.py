#!/usr/bin/env python
#
# Renders the visible releases of every mod, public and private, without
# writing anything. The log names the releases that are left out because of a
# missing file record, and the mods that can't be rendered at all.
#

from app import app
from app.models import Mod
from app.controllers.mod import render_mod_list

for mod in Mod.objects:
    for private in (False, True):
        try:
            render_mod_list([mod], private=private)
        except Exception:
            app.logger.exception('Failed to render mod %s!', mod.mid)

print('Done.')
