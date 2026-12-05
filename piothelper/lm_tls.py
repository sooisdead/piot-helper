"""Подсказки по вложенной ошибке подготовки TLS-реквизитов для контроллера ЛМ ЧЗ."""
import re

from . import logs


RULE_KEY = "lm_controller_tls"
_CONTINUATION = re.compile(r"^(?:\s*(?:caused by|причина|вложенная ошибка)\s*:|\s+(?:x509|tls|open)\s*:)", re.I)
_FILE_OPERAND = re.compile(
    r"""\b(?:open|stat|readfile|createfile)\s+["']?((?:[a-z]:)?[^:\r\n"'<>{}|]{1,512}?\."""
    r"""(?:pem|crt|cer|key|pfx|p12|der))["']?(?=\s*[:,)]|\s*$)""", re.I)


def records(lines, controller_rx):
    """Присоединяем только явно обозначенные продолжения события ЕСМ."""
    i = 0
    while i < len(lines):
        start = i
        i += 1
        if i < len(lines) and _CONTINUATION.match(lines[i]) and controller_rx and controller_rx.search(lines[start]):
            while i < len(lines) and _CONTINUATION.match(lines[i]):
                i += 1
            yield " ".join(line.strip() for line in lines[start:i])
        else:
            yield lines[start]


_REMEDIES = (
    (r"permission denied|access (?:is )?denied|отказано в доступе|доступ запрещ[её]н|0x80070005\b",
     "Отказано в доступе. В свойствах службы ЕСМ проверьте учётную запись на вкладке «Вход в систему». "
     "Для файла, ключа или хранилища из журнала проверьте права этой записи на указанную операцию."),
    (r"no such file or directory|cannot find the (?:file|path) specified|не уда[её]тся найти указанный (?:файл|путь)|"
     r"файл не найден|0x8007000[23]\b",
     "Файл или каталог не найден. На компьютере службы сверьте путь из журнала с настройкой ЕСМ. "
     "Исправьте путь или восстановите по нему штатный файл TLS для этого экземпляра."),
    (r"private key does not match public key|key values mismatch|key mismatch|"
     r"(?:закрытый |приватный )?ключ не соответствует сертификату",
     "Сертификат и закрытый ключ не образуют пару. В настройках ЕСМ укажите сертификат и ключ "
     "из одного комплекта, выданного для этого экземпляра."),
    (r"failed to find any PEM data|no start line|malformed certificate|invalid PEM|"
     r"неверный формат (?:PEM|сертификата)|ошибка разбора сертификата",
     "Не удалось прочитать формат сертификата или ключа. Проверьте назначение файла по пути из журнала "
     "и формат, ожидаемый ЕСМ. Повреждённый или подменённый файл восстановите из штатного комплекта."),
    (r"certificate (?:has expired|expired|is not yet valid)|CERT_E_EXPIRED|0x800b0101\b|"
     r"сертификат (?:просрочен|ещ[её] не действителен)|(?:ист[её]к срок действия сертификата|срок действия сертификата ист[её]к)",
     "Сертификат вне срока действия. Сверьте дату, время и часовой пояс на компьютере службы "
     "с началом и концом действия сертификата. Исправьте часы при расхождении. "
     "Если время верно и срок истёк, обновите сертификат для этого экземпляра."),
    (r"unknown (?:certificate )?authority|unable to get local issuer certificate|CERT_E_UNTRUSTEDROOT|0x800b0109\b|"
     r"неизвестный центр сертификации|недоверенный корневой",
     "Не подтверждён издатель сертификата. Сверьте цепочку сертификатов с комплектом ЕСП "
     "и настройками доверия службы. Восстановите недостающий сертификат издателя из проверенного комплекта."),
    (r"hostname mismatch|CERT_E_CN_NO_MATCH|certificate is valid for [^,\r\n]{1,253}, not |"
     r"doesn't contain any IP SANs|имя узла не соответствует сертификату",
     "Адрес контроллера не совпадает с именами в сертификате. Сверьте адрес контроллера в настройках ЕСМ "
     "с DNS-именами и IP-адресами в поле SAN сертификата. Исправьте адрес или закажите сертификат на нужное имя."),
    (r"CRYPT_E_EXISTS|0x80092005\b",
     "При добавлении сертификата Windows сообщила, что объект уже существует. Сверьте отпечаток сертификата "
     "ЕСМ с записью в хранилище, указанном в журнале. Если они совпадают, передайте код и отпечаток в ЕСП, "
     "чтобы уточнить причину повторного добавления."),
)


def advice(record: str, fallback: str) -> str:
    for pattern, remedy in _REMEDIES:
        if re.search(pattern, record, re.I):
            break
    else:
        remedy = fallback
    operand = _FILE_OPERAND.search(record)
    if operand:
        remedy += f"\nФайл из журнала: {operand.group(1)}"
    return remedy


def detail(record: str, fallback: str) -> str:
    text = advice(record, fallback)
    stamp = logs.TIMESTAMP.search(record)
    return f"{text}\nПоследняя запись в журнале: {stamp.group()}." if stamp else text
