FROM python:3.12-alpine
WORKDIR /work
COPY driftsafe /opt/driftsafe/driftsafe
ENV PYTHONPATH=/opt/driftsafe
USER nobody
ENTRYPOINT ["python", "-m", "driftsafe.cli"]
