FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN python -m pip install --no-cache-dir 'dissect>=3.20,<4'
WORKDIR /work
COPY parse.py prepare.py /work/
ENTRYPOINT ["python", "/work/prepare.py"]
