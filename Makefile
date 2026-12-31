.PHONY: install lint format test validate-configs serve demo docker-build docker-up docker-down clean

install:
	uv sync

lint:
	uv run ruff check src tests scripts

format:
	uv run ruff format src tests scripts

test:
	uv run pytest -v

validate-configs:
	uv run mini-soc validate-configs

serve:
	uv run mini-soc serve --host 0.0.0.0 --port 8090

demo:
	uv run python scripts/run_lab_demo.py --json-out reports/detection_effectiveness_report.json --md-out reports/detection_effectiveness_report.md

docker-build:
	docker build -t mini-soc-soar .

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down -v

clean:
	rm -rf data .pytest_cache .ruff_cache dist build *.db *.db-shm *.db-wal
