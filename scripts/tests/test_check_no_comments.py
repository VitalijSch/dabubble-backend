from scripts.check_no_comments import Comment, find_comments


def texts_of(file_name: str, text: str) -> list[str]:
    return [comment.text for comment in find_comments(file_name, text)]


def test_finds_line_and_trailing_comments_in_python_with_their_line_numbers() -> None:
    code = "# first\nanswer = 42  # second\n"

    assert find_comments("a.py", code) == [Comment(1, "# first"), Comment(2, "# second")]


def test_finds_type_ignore_and_noqa_because_they_are_comments_too() -> None:
    code = "import os  # noqa: F401\nvalue: int = 'a'  # type: ignore[assignment]\n"

    assert texts_of("a.py", code) == ["# noqa: F401", "# type: ignore[assignment]"]


def test_finds_module_class_and_function_docstrings() -> None:
    code = (
        '"""Module."""\n\n\nclass A:\n    """Class."""\n\n'
        '    def b(self) -> None:\n        """Method."""\n'
    )

    assert find_comments("a.py", code) == [
        Comment(1, '"""Module."""'),
        Comment(5, '"""Class."""'),
        Comment(8, '"""Method."""'),
    ]


def test_ignores_hash_signs_inside_python_strings() -> None:
    code = 'colour = "#fff"\nquery = """SELECT 1 # not a comment"""\n'

    assert find_comments("a.py", code) == []


def test_allows_a_shebang_on_the_first_line() -> None:
    assert find_comments("manage.py", "#!/usr/bin/env python\nimport sys\n") == []


def test_finds_full_line_and_trailing_comments_in_toml_yaml_and_makefiles() -> None:
    assert texts_of("pyproject.toml", '# rules\nselect = ["E"]  # errors\n') == [
        "# rules",
        "# errors",
    ]
    assert texts_of("compose.yaml", "services:  # all\n  db: {}\n") == ["# all"]
    assert texts_of("Makefile", "# targets\ncheck: ; uv run pytest\n") == ["# targets"]


def test_ignores_hash_signs_inside_quotes_and_urls() -> None:
    code = "colour = \"#fff\"\nurl: http://example.com/#top\nname = 'a # b'\n"

    assert find_comments("settings.toml", code) == []


def test_finds_comment_lines_in_dockerfiles_ignore_files_and_env_examples() -> None:
    assert texts_of("Dockerfile", "FROM python\n# install\n") == ["# install"]
    assert texts_of(".gitignore", "# caches\n.venv\n") == ["# caches"]
    assert texts_of(".env.example", "# secret\nDJANGO_SECRET_KEY=x\n") == ["# secret"]


def test_allows_the_dockerfile_syntax_line() -> None:
    assert find_comments("Dockerfile", "# syntax=docker/dockerfile:1\nFROM python\n") == []


def test_ignores_files_that_cant_hold_comments_like_markdown_and_json() -> None:
    assert find_comments("README.md", "# Title\n") == []
    assert find_comments("data.json", '{"a": "# b"}') == []
