# Matrix application in Python (scripts/e2e-devhost.sh, ADR-0121); opngw/ is the SDK's package,
# copied here by the script's build step.
FROM python:3.13-alpine
RUN pip install --no-cache-dir uvicorn==0.34.0 websockets==14.2
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY opngw ./opngw
COPY app.py ./
USER 65532
EXPOSE 8080
CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
