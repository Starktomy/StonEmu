class ResearchError(Exception):
    """An explicit research boundary or invalid artifact, never implicit success."""

    code = "research_error"


class ArtifactError(ResearchError):
    code = "invalid_artifact"


class Unsupported(ResearchError):
    code = "unsupported"


class ExecutionError(ResearchError):
    code = "execution_failed"

    def __init__(self, message, report=None):
        super().__init__(message)
        self.report = report
