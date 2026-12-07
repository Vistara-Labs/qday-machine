# Native images for Apple Silicon and for Intel/AMD Linux.
#   docker buildx bake --set "*.output=type=docker"
# On a Mac that only needs to run the demo, --load of the host platform is enough:
#   docker buildx build --platform linux/arm64 -t qday-machine --load .

group "default" {
  targets = ["qday"]
}

target "qday" {
  context    = "."
  dockerfile = "Dockerfile"
  platforms  = ["linux/amd64", "linux/arm64"]
  tags       = ["qday-machine:local"]
}
