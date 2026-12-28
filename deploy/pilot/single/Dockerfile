FROM python:3.12-slim
WORKDIR /app
COPY --chown=65532:65532 --chmod=0555 consecutive/run.py consecutive/run.py
COPY --chown=65532:65532 --chmod=0555 single/service.py single/service.py
USER 65532:65532
CMD ["python3","-IB","single/service.py"]
