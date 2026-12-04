#!/bin/bash
# Прозрачная обёртка над gigacode: пишет аргументы, окружение и весь трафик ACP.
# Подставьте её вместо gigacode для десктоп-приложения, чтобы увидеть, что ОНО передаёт.
#   REAL_GIGACODE=/реальный/путь/gigacode  (по умолчанию — `which -a gigacode`, не этот файл)
# Логи: ~/acp-sniff/<время>-<pid>.{args,env,in,out,err}
# ВНИМАНИЕ: .env и .in могут содержать токены — не пересылайте их никому.
REAL="${REAL_GIGACODE:-$(which -a gigacode | grep -v "$0" | head -1)}"
DIR="$HOME/acp-sniff"; mkdir -p "$DIR"
P="$DIR/$(date +%Y%m%d-%H%M%S)-$$"
printf '%q ' "$REAL" "$@" > "$P.args"; echo >> "$P.args"
pwd >> "$P.args"
env | sort > "$P.env"
tee -a "$P.in" | "$REAL" "$@" 2>>"$P.err" | tee -a "$P.out"
