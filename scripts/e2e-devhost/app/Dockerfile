# Test application and driver of scripts/e2e-devhost.sh (built on the Docker host, pushed to the
# installation's internal registry as localhost:5000/e2e/app).
FROM python:3.13-alpine
RUN pip install --no-cache-dir pg8000==1.31.2 cryptography==44.0.1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY app.py driver.py monorepo.py /app/
USER 65532
EXPOSE 8080
CMD ["python", "/app/app.py"]
