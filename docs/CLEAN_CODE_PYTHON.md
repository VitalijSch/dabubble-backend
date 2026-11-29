# Clean Code for Python and Django

Adds to `CLEAN_CODE.md`; every rule there still holds. Names follow Python casing: `snake_case` for functions and variables, `PascalCase` for classes, `UPPER_CASE` for constants.

## Types stay honest

- Every function has full type hints; `mypy --strict` passes.
- No `Any`, no `typing.cast`. Narrow with a check (`isinstance`, `is None`) instead.
- No `# type: ignore` and no `# noqa`. Both are comments, so the comment check rejects them, and `ruff check --ignore-noqa` makes `noqa` a no-op anyway.
- A typing gap in a third-party package is handled once in `pyproject.toml` with a per-module mypy override (`ignore_missing_imports`, or `disallow_subclassing_any = false` for modules that must subclass an untyped class), never inline.
- Data from outside (request bodies, query strings, headers, files, third-party APIs) is untrusted until a DRF serializer, a Ninja/Pydantic schema or a Django form checks it.
- No `pytest.mark.skip`, `pytest.mark.xfail` or `pytest.skip()` in a commit.

## No comments, no docstrings

- Docstrings are comments too. Modules, classes and functions have none; the name and the tests say what they do.
- An empty class body is `pass`, not a docstring.
- Text a tool publishes is data, not a comment: drf-spectacular reads API descriptions from docstrings, so views pass `description=` to `extend_schema`, and serializers that need a schema description set `__doc__ = "..."` explicitly.

## Results and errors

- Expected failure is a typed result (a small frozen `dataclass` or a union of them) or a specific exception class named after what happened (`EmailAlreadyTaken`). Never a bare `Exception`, never `None` as a failure signal.
- No bare `except:` and no `except Exception:` that swallows. `try` blocks hold only the one call that can fail.
- Translate third-party and database errors into our own exceptions or results inside the app's service layer, so views see only our names.

## Functions and arguments

- At most three arguments (`max-args = 3`). More → one dataclass or a keyword-only group.
- No boolean flag arguments (Ruff `FBT`): write two functions, or make the boolean keyword-only (`def test_x(*, accepted: bool)`). Framework callbacks with a fixed positional signature (DRF's `validate_<field>(self, value)`) are exempt per file.
- Numbers and strings that mean something are named constants (Ruff `PLR2004`); in tests use `HTTPStatus.OK`, not `200`.

## Django

- Business logic lives in `services.py` (changes something) and `selectors.py` (answers a question), never in views, serializers, models' `save()` or signals. This is command–query separation at the module level.
- Views are thin: check the input, call one service or selector, return the answer.
- Querysets that mean something get a name on a custom manager or queryset (`Message.objects.unread_by(user)`), not a chain repeated in several places.
- Avoid N+1 queries with `select_related` / `prefetch_related`, and test the query count of list endpoints.
- Settings come from the environment through one place (`config/settings/base.py`); code reads `settings`, never `os.environ`.

## Enforced by the tools

- Ruff selects `ANN`, `ARG`, `BLE`, `C90`, `ERA`, `FBT`, `PGH`, `PIE`, `PLR0913` (`max-args = 3`), `PLR2004`, `RET`, `SIM` and `TID` on top of the defaults. `TID` bans `typing.Any`, `typing.cast`, `pytest.skip`, `pytest.mark.skip`, `pytest.mark.skipif` and `pytest.mark.xfail`.
- `make check` runs `ruff check --ignore-noqa .` and `scripts/check_no_comments.py`, which fails on every comment and docstring in Python (using `tokenize` and `ast`, so strings never count), TOML, YAML, the Makefile, the Dockerfile, ignore files and `.env.example`. Allowed: a shebang, Dockerfile `# syntax=`, and generated files (migrations, `openapi.yaml`, `uv.lock`).
- Per-file Ruff exemptions exist only for fixed framework signatures (`views.py`: unused `request`; `serializers.py`: positional boolean in `validate_<field>`) and for scripts and hooks that run fixed subprocess commands.
