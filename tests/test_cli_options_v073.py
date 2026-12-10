"""v0.7.3: the same short/long options in every command."""
from f5auditdns.cli import parser


def parse(*argv):
    return parser().parse_args(list(argv))


def test_connection_options_short_and_long():
    a = parse("collect", "-ho", "192.0.2.20", "-u", "auditor", "-p", "x", "-o", "RAW")
    b = parse("collect", "--host", "192.0.2.20", "--user", "auditor", "--password", "x", "--output", "RAW")
    c = parse("collect", "--host", "192.0.2.20", "--user", "auditor", "--save-raw", "RAW")   # old name still works
    assert (a.host, a.user, a.password, a.save_raw) == (b.host, b.user, b.password, b.save_raw) == \
        ("192.0.2.20", "auditor", "x", "RAW")
    assert c.save_raw == "RAW"
    v = parse("validate", "--host", "dns01.example.com", "--user", "auditor")
    assert (v.host, v.user) == ("dns01.example.com", "auditor")


def test_offline_commands_share_raw_ips_output_change():
    d1 = parse("decom", "-r", "RAW", "-i", "ips.txt", "-o", "OUT")
    d2 = parse("decom", "--raw", "RAW", "--ips", "ips.txt", "--output", "OUT")
    assert (d1.from_raw, d1.ips, d1.out) == (d2.from_raw, d2.ips, d2.out) == ("RAW", "ips.txt", "OUT")
    assert parse("decom", "-r", "RAW", "-i", "ips.txt").out is None   # default DECOM_YYYY_MM_DD
    a = parse("analyze", "-r", "RAW", "-i", "ips.txt", "-o", "A.xlsx")
    assert (a.from_raw, a.ip_file, a.out) == ("RAW", "ips.txt", "A.xlsx")
    assert parse("analyze", "--raw", "RAW", "--ips", "x.txt").ip_file == "x.txt"
    g = parse("diagram", "-r", "RAW", "-i", "ips.txt", "-f", "app.example.com", "-o", "MAP")
    assert (g.from_raw, g.ips, g.filter, g.out) == ("RAW", "ips.txt", ["app.example.com"], "MAP")


def test_main_help_has_examples_for_every_mode():
    text = parser().format_help()
    for mode in ("validate", "collect", "decom", "analyze", "diagram"):
        assert f"f5auditdns {mode} " in text, mode
    for opt in ("-ho, --host", "-u,  --user", "-p,  --password", "-o,  --output", "-r,  --raw", "-i,  --ips"):
        assert opt in text, opt
