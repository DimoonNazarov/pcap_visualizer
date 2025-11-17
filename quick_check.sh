#!/bin/bash
# Быстрая проверка качества замены ссылок

SESSION_DIR="$1"

if [ -z "$SESSION_DIR" ]; then
    echo "Usage: $0 <session_directory>"
    exit 1
fi

HTML_FILE="$SESSION_DIR/page_001/index.html"

if [ ! -f "$HTML_FILE" ]; then
    echo "❌ Файл не найден: $HTML_FILE"
    exit 1
fi

echo "🔍 Проверка замены ссылок в $HTML_FILE"
echo "=" | awk '{for(i=0;i<80;i++)printf "=";printf "\n"}'

# Проверяем внешние ссылки (http://)
EXTERNAL=$(grep -oE '(href|src)="http[^"]*"' "$HTML_FILE" | wc -l)
echo "❌ Внешние ссылки (http://):     $EXTERNAL"

# Проверяем локальные файлы
LOCAL=$(grep -oE '(href|src)="[^"]*\.(js|css|png|jpg|gif)"' "$HTML_FILE" | grep -v 'http' | wc -l)
echo "✓ Локальные файлы:                $LOCAL"

# Проверяем относительные пути
RELATIVE=$(grep -oE '(href|src)="\.\./page_[^"]*"' "$HTML_FILE" | wc -l)
echo "✓ Относительные пути (../):       $RELATIVE"

# Итоговая оценка
TOTAL=$((EXTERNAL + LOCAL + RELATIVE))
GOOD=$((LOCAL + RELATIVE))

if [ $TOTAL -eq 0 ]; then
    echo ""
    echo "⚠️  Нет ссылок на ресурсы!"
else
    QUALITY=$((GOOD * 100 / TOTAL))
    echo ""
    echo "🎯 Качество замены: $QUALITY%"
    
    if [ $QUALITY -ge 95 ]; then
        echo "✅ ОТЛИЧНО - почти все ссылки локальные!"
    elif [ $QUALITY -ge 80 ]; then
        echo "✓ ХОРОШО - большинство ссылок заменены"
    elif [ $QUALITY -ge 50 ]; then
        echo "⚠️  СРЕДНЕ - много незамененных ссылок"
    else
        echo "❌ ПЛОХО - большинство ссылок не заменены!"
    fi
fi

echo ""
echo "📝 Примеры ссылок:"
echo "-" | awk '{for(i=0;i<80;i++)printf "-";printf "\n"}'

echo ""
echo "Внешние (НЕ заменены):"
grep -oE '(href|src)="http[^"]*"' "$HTML_FILE" | head -3

echo ""
echo "Локальные (правильно):"
grep -oE '(href|src)="[^"]*\.(js|css|png|jpg)"' "$HTML_FILE" | grep -v 'http' | head -3

