pipeline {
    agent any

    options {
        disableConcurrentBuilds()
    }

    environment {
        IMAGE = 'tiendasegura-ev3'
        CONTAINER = 'tiendasegura-ev3'
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm

                sh '''
                    mkdir -p reports
                    rm -f reports/bandit-antes.json
                    rm -f reports/pip-audit-antes.json
                    rm -f reports/zap-antes.html
                    rm -f reports/zap-antes.json
                '''
            }
        }

        stage('Bandit') {
            steps {
                sh '''
                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -e HOME=/tmp \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        python:3.11-slim \
                        sh -c '
                            set -eu

                            python -m venv /tmp/tools
                            /tmp/tools/bin/pip install -q bandit

                            codigo=0

                            /tmp/tools/bin/bandit \
                                -r app.py \
                                -f json \
                                -o reports/bandit-antes.json || codigo=$?

                            case "$codigo" in
                                0|1) ;;
                                *) exit "$codigo" ;;
                            esac

                            python -c "
import json
import sys

with open(sys.argv[1]) as archivo:
    reporte = json.load(archivo)

assert isinstance(reporte.get(\\"results\\"), list)
assert not reporte.get(\\"errors\\")

print(\\"Hallazgos Bandit:\\", len(reporte[\\"results\\"]))
" reports/bandit-antes.json

                            echo "Bandit finalizado con codigo $codigo"
                        '
                '''
            }
        }

        stage('Dependencias') {
            steps {
                sh '''
                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -e HOME=/tmp \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        python:3.11-slim \
                        sh -c '
                            set -eu

                            python -m venv /tmp/tools
                            /tmp/tools/bin/pip install -q pip-audit

                            codigo=0

                            /tmp/tools/bin/pip-audit \
                                -r requirements.txt \
                                -f json \
                                -o reports/pip-audit-antes.json || codigo=$?

                            case "$codigo" in
                                0|1) ;;
                                *) exit "$codigo" ;;
                            esac

                            python -c "
import json
import sys

with open(sys.argv[1]) as archivo:
    reporte = json.load(archivo)

dependencias = reporte.get(\\"dependencies\\")

assert isinstance(dependencias, list)
assert dependencias
assert all(isinstance(d.get(\\"vulns\\"), list) for d in dependencias)

total = sum(len(d[\\"vulns\\"]) for d in dependencias)

print(\\"Dependencias analizadas:\\", len(dependencias))
print(\\"Hallazgos pip-audit:\\", total)
" reports/pip-audit-antes.json

                            echo "pip-audit finalizado con codigo $codigo"
                        '
                '''
            }
        }

        stage('Build') {
            steps {
                sh '''
                    docker build \
                        -t "$IMAGE:$BUILD_NUMBER" .
                '''
            }
        }

        stage('Test') {
            steps {
                sh '''
                    docker run --rm \
                        --mount type=bind,src="$WORKSPACE/test_app.py",dst=/app/test_app.py,readonly \
                        "$IMAGE:$BUILD_NUMBER" \
                        python -m unittest -v test_app
                '''
            }
        }

        stage('Deploy') {
            steps {
                sh '''
                    if docker container inspect "$CONTAINER" >/dev/null 2>&1; then
                        docker rm -f "$CONTAINER"
                    fi

                    docker run -d \
                        --name "$CONTAINER" \
                        -p 127.0.0.1:5000:5000 \
                        -e DEBUG_METRICS=1 \
                        "$IMAGE:$BUILD_NUMBER"
                '''
            }
        }

        stage('Verify') {
            steps {
                sh '''
                    for intento in $(seq 1 15); do
                        if docker exec "$CONTAINER" python -c 'import urllib.request; r = urllib.request.urlopen("http://127.0.0.1:5000/health", timeout=2); assert r.status == 200' >/dev/null 2>&1; then
                            echo "TiendaSegura responde correctamente"
                            exit 0
                        fi

                        sleep 2
                    done

                    docker logs "$CONTAINER"
                    exit 1
                '''
            }
        }

        stage('OWASP ZAP') {
            steps {
                sh '''
                    codigo=0

                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -e HOME=/tmp \
                        --network "container:$CONTAINER" \
                        -v "$WORKSPACE/reports:/zap/wrk:rw" \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-baseline.py \
                        -t http://127.0.0.1:5000 \
                        -r zap-antes.html \
                        -J zap-antes.json || codigo=$?

                    case "$codigo" in
                        0|1|2) ;;
                        *) exit "$codigo" ;;
                    esac

                    test -s reports/zap-antes.html
                    test -s reports/zap-antes.json

                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -v "$WORKSPACE/reports:/reports:ro" \
                        python:3.11-slim \
                        python -c '
import json
import sys

with open(sys.argv[1]) as archivo:
    reporte = json.load(archivo)

sitios = reporte.get("site")

assert isinstance(sitios, list) and sitios
assert all(isinstance(s.get("alerts"), list) for s in sitios)

total = sum(len(s["alerts"]) for s in sitios)

print("Sitios analizados por ZAP:", len(sitios))
print("Alertas ZAP:", total)
' /reports/zap-antes.json

                    echo "OWASP ZAP finalizado con codigo $codigo"
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts(
                artifacts: 'reports/bandit-antes.json,reports/pip-audit-antes.json,reports/zap-antes.html,reports/zap-antes.json',
                allowEmptyArchive: true,
                fingerprint: true
            )
        }
    }
}
