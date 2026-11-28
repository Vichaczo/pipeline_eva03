FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5000

CMD ["python", "-c", "from app import app, init_db; init_db(); app.run(host='0.0.0.0', port=5000, debug=False)"]
