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
    }
}
