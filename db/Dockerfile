FROM python:3.12-slim

WORKDIR /app

COPY db/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY db /app/db

CMD ["python", "-m", "db.database"]
