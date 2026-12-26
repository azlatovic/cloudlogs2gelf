FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY LICENSE ./
COPY cloudlogs2gelf ./cloudlogs2gelf

# The data directory must belong to this user before the volume is created.
RUN useradd --system --uid 10001 --no-create-home cl2g \
    && install -d -o cl2g -g cl2g -m 0700 /data
USER cl2g
VOLUME /data
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=8s --start-period=15s \
    CMD ["python", "-m", "cloudlogs2gelf", "health"]
CMD ["python", "-m", "cloudlogs2gelf"]
