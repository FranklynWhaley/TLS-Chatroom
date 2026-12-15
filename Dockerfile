FROM rust:latest

WORKDIR /app

COPY . .

RUN cargo build --release

EXPOSE 3500

CMD ["./target/release/rusty"]
