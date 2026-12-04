FROM python:3.12-slim

WORKDIR /app

# Install backend dependencies
COPY backend/requirements.txt .

RUN pip install --no-cache-dir \
    --trusted-host pypi.org \
    --trusted-host files.pythonhosted.org \
    -r requirements.txt

# Copy backend code
COPY backend/ ./backend/

ENV PORT=8001

EXPOSE 8001

CMD ["python", "-m", "backend.api"]