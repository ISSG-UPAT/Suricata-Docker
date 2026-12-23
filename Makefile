# Suricata image build helpers
DOCKER_USERNAME ?= issgupat
IMAGE_TAG ?= 8.0.2
TAG ?= latest
IMAGE_NAME ?= suricata-docker-sand5g
IMAGE_NAME_MODIFIED ?= suricata-docker-sand5g-modified
DOCKERFILE ?= src/Dockerfile
DOCKERFILE_MODIFIED ?= src/Dockerfile-modified
MODES ?= n2 n3 n4 sbi

.PHONY: all build build-modified run test up down logs push delete delete-modified clean help

all: help

build:
	docker build \
		--build-arg SURICATA_VERSION=$(IMAGE_TAG) \
		-t $(IMAGE_NAME) \
		-f $(DOCKERFILE) .

# Layer the current scripts and rules on top of the base image (fast)
build-modified:
	docker build \
		--build-arg BASE_IMAGE=$(IMAGE_NAME) \
		-t $(IMAGE_NAME_MODIFIED) \
		-f $(DOCKERFILE_MODIFIED) .

run:
	docker run -it --rm --entrypoint /bin/bash $(IMAGE_NAME_MODIFIED)

# Validate every ruleset against the shipped suricata.yaml (suricata -T)
test:
	@for m in $(MODES); do \
		echo "== suricata -T ($$m.rules)"; \
		docker run --rm --entrypoint suricata $(IMAGE_NAME_MODIFIED) \
			-T -c /home/suricaty/custom/suricata.yaml -S /home/suricaty/custom/$$m.rules || exit 1; \
	done

up:
	docker compose up -d

down:
	docker compose down

logs:
	docker compose logs -f

push:
	docker tag $(IMAGE_NAME) $(DOCKER_USERNAME)/$(IMAGE_NAME):$(TAG)
	docker push $(DOCKER_USERNAME)/$(IMAGE_NAME):$(TAG)

delete:
	docker rmi -f $(IMAGE_NAME)

delete-modified:
	docker rmi -f $(IMAGE_NAME_MODIFIED)

clean: delete-modified
	docker image prune -f

help:
	@echo "Makefile for the Suricata Docker image"
	@echo ""
	@echo "Targets:"
	@echo "  build            Build the base Suricata image from source"
	@echo "  build-modified   Layer current scripts and rules on the base image"
	@echo "  run              Interactive shell in the modified image"
	@echo "  test             Run 'suricata -T' for each ruleset ($(MODES))"
	@echo "  up / down / logs docker compose helpers"
	@echo "  push             Tag and push the base image to Docker Hub"
	@echo "  delete           Remove the base image"
	@echo "  delete-modified  Remove the modified image"
	@echo "  clean            Remove modified image + dangling layers"
	@echo ""
	@echo "Variables: IMAGE_TAG=$(IMAGE_TAG) IMAGE_NAME=$(IMAGE_NAME) TAG=$(TAG)"
