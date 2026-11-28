FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SANDBOX_DATA_DIR=/data

WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt \
    && useradd --create-home --uid 10002 sandbox \
    && mkdir -p /data \
    && chown sandbox:sandbox /data

COPY app ./app

USER sandbox
EXPOSE 8001

CMD ["uvicorn", "app.agent:app", "--host", "0.0.0.0", "--port", "8001"]
