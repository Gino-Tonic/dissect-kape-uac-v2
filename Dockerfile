FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update \
    && apt-get install --no-install-recommends -y 7zip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
COPY requirements.txt /work/
RUN python -m pip install --no-cache-dir --requirement requirements.txt \
    && python -m pip check
COPY triage_archives.py process_collection.py parse_artifacts.py watch_triage.py /work/
ENTRYPOINT ["python", "/work/watch_triage.py"]
