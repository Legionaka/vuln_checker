"""Safety tests for loading development fixture records."""

import pytest

from app.seed import main


def test_seed_requires_explicit_fixture_opt_in(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main([])

    assert error.value.code == 2
    assert "refusing to load fixtures without --allow-fixtures" in capsys.readouterr().err
