# Image for Anthropic's OSS Scanner (github.com/anthropics/oss-scanner). The scanner builds it with the
# checkout as context and then audits /src with no network, so everything the tests, the fuzz harnesses
# and an ASan rebuild of capstone need is fetched here.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

# clang and cmake are only for rebuilding capstone under AddressSanitizer (see threat_model.md).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates build-essential clang cmake git \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

# The editable install CI uses, plus atheris at the version the Fuzzing workflow pins.
RUN python -m pip install --upgrade pip \
    && python -m pip install -e ".[dev]" \
    && python -m pip install "atheris==3.1.0"

# The capstone sdist matching the installed wheel, kept for an offline ASan rebuild.
RUN mkdir -p /opt/sdist \
    && python -m pip download --no-deps --no-binary capstone -d /opt/sdist \
       "capstone==$(python -c 'import capstone; print(capstone.__version__)')"

# Seed corpora for every fuzz target, built from the XOR-obfuscated fixtures in tests/.
RUN for p in binary formats buffer report synthesis; do \
      python fuzzing/generate_seeds.py "/opt/corpus/$p" --profile "$p"; \
    done

RUN python -c "import capstone, lief, smda; print('smda', smda.__version__, 'capstone', capstone.__version__, 'lief', lief.__version__)"

# A failing test must not fail the image; the log shows it.
RUN python -m pytest -q -p no:cacheprovider -m "not slow" tests/ \
    || echo "WARNING: pytest reported failures"
