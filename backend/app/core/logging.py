"""Process logging configuration."""

import logging


def configure_logging() -> None:
    """Configure concise structured-by-field standard logs."""

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
