SecureAI - scam and phishing checker (backend + web app)

FOLDER
  app\      backend code (FastAPI)
  web\      the web app (served at /app/)
  scripts\  training and data scripts
  tests\    automatic tests
  data\ and trained_models\  your dataset and trained model (copied from the old folder)

RUN
  Double-click START_SERVER.bat, then open http://localhost:8001/app/
  API docs: http://localhost:8001/docs
TEST
  Double-click RUN_TESTS.bat (needs the server window closed or not, either is fine)
