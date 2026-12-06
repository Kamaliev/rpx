Сниффер TLS ClientHello и HTTP Host можно проверить с nightly и [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/setup.html).

```sh
mkdir -p fuzz/corpus/sniff
cp fuzz/seeds/sniff/* fuzz/corpus/sniff/
cargo +nightly fuzz run sniff -- -max_total_time=3600 -max_len=16384 -print_final_stats=1
```

Для проверки разбора DNS-записей, EDNS и TTL:

```sh
mkdir -p fuzz/corpus/dns_wire
cp fuzz/seeds/dns_wire/* fuzz/corpus/dns_wire/
cargo +nightly fuzz run dns_wire -- -max_total_time=60 -max_len=65535 -print_final_stats=1
```

Для проверки разбора ответа VLESS и фрагментированных блоков Vision:

```sh
cargo +nightly fuzz run vless_response -- -max_total_time=30 -max_len=16384 -print_final_stats=1
```
