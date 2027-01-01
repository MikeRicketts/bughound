- Packages come from PyPI, installed from the names you give. Those that exist only as source are built for you, but there is no compiler: if one needs that, ask for a newer version that is ready-made, or leave it out. System packages cannot be added.

## `app`: how to install it

- `python`: `"3.11"`, `"3.12"`, `"3.13"` or `"3.14"`. Choose what the project asks for in its Dockerfile, `.python-version` or `requires-python`. With `redis` it must be `"3.11"` or `"3.12"`.
- `packages`: a list such as `["flask>=3,<4"]`. Leave it out to use `requirements.txt` or `pyproject.toml` from `directory`. Only names, versions and extras are allowed.
- `directory`: the folder inside the project that the app runs from. Leave it out for the top folder.
---
Leave it out of `packages` and let `build` write a small stand-in module of the same name next to the app's code, with the names that the app imports.
