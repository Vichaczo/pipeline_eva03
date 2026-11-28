pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        skipDefaultCheckout(true)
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
                    rm -f reports/bandit-despues.json
                    rm -f reports/pip-audit-despues.json
                    rm -f reports/zap-despues.html
                    rm -f reports/zap-despues.json
                '''
            }
        }

        stage('Bandit') {
            steps {
                sh '''
                    codigo=0

                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -e HOME=/tmp \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        python:3.11-slim \
                        sh -c '
                            python -m venv /tmp/tools || exit 3
                            /tmp/tools/bin/pip install -q bandit || exit 3

                            /tmp/tools/bin/bandit \
                                -r app.py \
                                -f json \
                                -o reports/bandit-despues.json
                        ' || codigo=$?

                    case "$codigo" in
                        0|1) ;;
                        *) exit "$codigo" ;;
                    esac

                    docker run --rm \
                        -v "$WORKSPACE/reports:/reports:ro" \
                        python:3.11-slim \
                        python -c '
import json

with open("/reports/bandit-despues.json") as archivo:
    reporte = json.load(archivo)

assert isinstance(reporte.get("results"), list)
assert not reporte.get("errors")
print("Hallazgos Bandit:", len(reporte["results"]))
'
                '''
            }
        }

        stage('Dependencias') {
            steps {
                sh '''
                    codigo=0

                    docker run --rm \
                        --user "$(id -u):$(id -g)" \
                        -e HOME=/tmp \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        python:3.11-slim \
                        sh -c '
                            python -m venv /tmp/tools || exit 3
                            /tmp/tools/bin/pip install -q pip-audit || exit 3

                            /tmp/tools/bin/pip-audit \
                                -r requirements.txt \
                                -f json \
                                -o reports/pip-audit-despues.json
                        ' || codigo=$?

                    case "$codigo" in
                        0|1) ;;
                        *) exit "$codigo" ;;
                    esac

                    docker run --rm \
                        -v "$WORKSPACE/reports:/reports:ro" \
                        python:3.11-slim \
                        python -c '
import json

with open("/reports/pip-audit-despues.json") as archivo:
    reporte = json.load(archivo)

dependencias = reporte.get("dependencies")
assert isinstance(dependencias, list) and dependencias
assert all(isinstance(d.get("vulns"), list) for d in dependencias)

print("Dependencias analizadas:", len(dependencias))
print("Hallazgos pip-audit:", sum(len(d["vulns"]) for d in dependencias))
'
                '''
            }
        }

        stage('Build') {
            steps {
                sh 'docker build -t "$IMAGE:$BUILD_NUMBER" .'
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
                withCredentials([
                    string(credentialsId: 'tiendasegura-secret-key', variable: 'SECRET_KEY'),
                    string(credentialsId: 'tiendasegura-admin-pass', variable: 'ADMIN_PASS'),
                    string(credentialsId: 'tiendasegura-jperez-pass', variable: 'JPEREZ_PASS'),
                    string(credentialsId: 'tiendasegura-mgonzalez-pass', variable: 'MGONZALEZ_PASS')
                ]) {
                    sh '''
                        set +x

                        if docker container inspect "$CONTAINER" >/dev/null 2>&1; then
                            docker rm -f "$CONTAINER"
                        fi

                        docker run -d \
                            --name "$CONTAINER" \
                            -p 127.0.0.1:5000:5000 \
                            -e SECRET_KEY \
                            -e ADMIN_PASS \
                            -e JPEREZ_PASS \
                            -e MGONZALEZ_PASS \
                            -e DEBUG_METRICS=1 \
                            "$IMAGE:$BUILD_NUMBER"
                    '''
                }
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
                    chmod g+w "$WORKSPACE/reports"

                    codigo=0

                    docker run --rm \
                        --group-add "$(id -g)" \
                        --network "container:$CONTAINER" \
                        -v "$WORKSPACE/reports:/zap/wrk:rw" \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-baseline.py \
                        -t http://127.0.0.1:5000 \
                        -r zap-despues.html \
                        -J zap-despues.json || codigo=$?

                    case "$codigo" in
                        0|1|2) ;;
                        *) exit "$codigo" ;;
                    esac

                    test -s reports/zap-despues.html
                    test -s reports/zap-despues.json

                    docker run --rm \
                        -v "$WORKSPACE/reports:/reports:ro" \
                        python:3.11-slim \
                        python -c '
import json

with open("/reports/zap-despues.json") as archivo:
    reporte = json.load(archivo)

sitios = reporte.get("site")
assert isinstance(sitios, list) and sitios
assert all(isinstance(s.get("alerts"), list) for s in sitios)

print("Sitios analizados por ZAP:", len(sitios))
print("Alertas ZAP:", sum(len(s["alerts"]) for s in sitios))
'

                    echo "OWASP ZAP finalizado con codigo $codigo"
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts(
                artifacts: 'reports/bandit-despues.json,reports/pip-audit-despues.json,reports/zap-despues.html,reports/zap-despues.json',
                allowEmptyArchive: true,
                fingerprint: true
            )
        }
    }
}
