# Известные исходники легитимных тестовых PE

Go 1.27.5, GOOS=windows; hello/hello.go собирался с GOARCH=amd64 и 386, fileinfo/fileinfo.go — amd64. Команда: `go build -trimpath -o OUTPUT SOURCE.go`. Четвёртый файл — релизный winscan.exe (`go build -buildvcs=false -trimpath`). Файлы сканировались, но не исполнялись. SHA-256 и результаты — `../results/benchmark/benchmark.json`. Обе ML дали ложные срабатывания на 4/4 файлах; это не репрезентативная оценка FPR.
