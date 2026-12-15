# Plugins

Server-specific extras (your own pages, checks, programs) don't belong in the package, they belong in a plugin folder. That keeps
the package generic and lets you update it with `git pull` without losing your own modules.

Plugins live in `$SM_DATA_DIR/plugins/<name>/` (default `/var/lib/server-manager/plugins/`, changeable with the environment variable
`SM_PLUGINS_DIR`). The manager loads them at startup.

## Layout

```
plugins/
  my_module/
    plugin.json
    my_module.py     # Python module (optional)
    page.js          # UI (optional)
```

`plugin.json`:

```json
{
  "title": "My module",
  "module": "my_module.py",
  "scripts": ["page.js"],
  "config_defaults": {"my_module": {"value": 1}},
  "provides": []
}
```

| Field | Meaning |
|---|---|
| `title` | Display name (Settings → Detection lists the loaded plugins) |
| `module` | Python file in the plugin folder. It is loaded as `app.modules.<name>`, so relative imports like `from .. import auth` and `from ..config import CFG` work as in built-in modules |
| `scripts` | JavaScript files. They are loaded through `/plugins.js` before the UI starts and call `registerPage({...})` (see `app/static/p_*.js`) |
| `config_defaults` | New top-level config keys with default values (can be overridden in `config.json`). Existing keys of the package cannot be replaced |
| `provides` | Capabilities the plugin takes over. `admin_ips`: the plugin manages the admin addresses itself, and the settings page then only shows a note |

## Quick start with the example

The repository contains a working example: `examples/hello-plugin/` (a page, an API, a check).

```bash
sudo cp -r examples/hello-plugin /var/lib/server-manager/plugins/hello
sudo chown -R root:root /var/lib/server-manager/plugins/hello
sudo chmod -R go-w /var/lib/server-manager/plugins/hello
sudo systemctl restart servermanager
```

"Hello plugin" then shows up in the menu. To change it, edit the files in the plugin folder and restart the service (JavaScript
changes only need a page reload).

## Python module

```python
from flask import Blueprint, jsonify
from ..auth import admin_only
from ..config import CFG

bp = Blueprint("my_module", __name__, url_prefix="/api/my_module")    # optional

@bp.get("/")
def index():
    return jsonify(value=CFG["my_module"]["value"])

def checks():                       # optional: health checks for the dashboard
    return [dict(id="my_module.ok", group="My module", name="Check", status="ok", message="running")]
```

Optional hooks:

* `log_sources()` returns a list of `dict(id="kind:name", label=..., group=...)`: extra sources for the log view
* `read_log(kind, name, lines, grep)` returns `(lines, source)`, or `None` if `kind` does not belong to the plugin
* `config_files(add, configfiles)`: more files for the config editor (`add(id, label, group, path, validate=None, apply=None, readonly=False, note="")`)

A page needs its group in `checks()` to match the menu entry so that the status dot is right: set
`GROUP_OF.my_module = ['My module'];` in the script file.

## Translations

A plugin page can ship its own translations. In `page.js`, after registering the page, call

```js
addTranslations('de', { 'Hello world': 'Hallo Welt' });
```

Keys are the English texts; see [LANGUAGES.md](LANGUAGES.md) for the matching rules.

## Security

Plugins run with all the rights of the manager (root). A plugin is therefore only loaded if the plugin folder, `plugin.json`, the
module and the scripts belong to root or to the manager's user and are **not writable** for group or others. Paths in the manifest
must not leave the plugin folder. A broken plugin is skipped (error in the journal and under Settings → Detection), and the manager
starts anyway.
