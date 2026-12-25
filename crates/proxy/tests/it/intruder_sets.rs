//! Made-up attacks with one known odd answer each, for the tests of how Intruder ranks results.
//! Every set is the same on every run. Its ordinary answers vary the way a real server's do
//! (tokens, timings, names, amounts, the payload coming back), so that telling the odd one takes
//! more than "this answer is not like that one".

/// One answer of a made-up server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

/// An attack: its payloads, the server's answer to each, and which payload's answer is odd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    pub name: &'static str,
    pub exchanges: Vec<(String, Reply)>,
    pub odd: String,
}

/// The same numbers on every run.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[usize::try_from(self.below(of.len() as u64)).unwrap_or(0)]
    }

    fn hex(&mut self, digits: usize) -> String {
        (0..digits)
            .map(|_| char::from(b"0123456789abcdef"[usize::from(self.next() as u8 & 15)]))
            .collect()
    }
}

const SYLLABLES: [&str; 16] = [
    "ba", "co", "di", "fen", "gor", "hu", "jal", "ki", "lum", "mo", "nar", "po", "ri", "sol", "ta",
    "ven",
];

fn word(dice: &mut Dice) -> String {
    let parts = 2 + dice.below(3);
    (0..parts).map(|_| dice.pick(&SYLLABLES)).collect()
}

/// `count` different words, the ones in `first` leading.
fn words(dice: &mut Dice, first: &[&str], count: usize) -> Vec<String> {
    let mut out: Vec<String> = first.iter().map(ToString::to_string).collect();
    while out.len() < count {
        let next = word(dice);
        if !out.contains(&next) {
            out.push(next);
        }
    }
    out
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_uppercase().chain(chars).collect::<String>()
    })
}

/// A shop's search page over many lines. The word searched for comes back three times, the page
/// has words of its own that are payloads too (`search`, `cart`, `account`), a form token and a
/// render time. For one word the "nothing found" line is a database message instead.
pub fn html_lines() -> Set {
    let mut dice = Dice(11);
    let payloads = words(
        &mut dice,
        &["search", "cart", "account", "a", "it", "shop"],
        600,
    );
    let odd = payloads[412].clone();
    let exchanges = payloads
        .into_iter()
        .map(|p| {
            let result = if p == odd {
                "    <p class=\"empty\">Query failed near the end of input.</p>"
            } else {
                "    <p class=\"empty\">Nothing found. Try another word.</p>"
            };
            let body = format!(
                "<!doctype html>\n<html>\n<head>\n  <title>{p} - shop</title>\n  <link rel=\"stylesheet\" href=\"/s.css\">\n</head>\n<body>\n  <nav>\n    <a href=\"/search\">search</a>\n    <a href=\"/cart\">cart</a>\n    <a href=\"/account\">account</a>\n  </nav>\n  <form action=\"/search\">\n    <input type=\"hidden\" name=\"token\" value=\"{token}\">\n    <input name=\"q\" value=\"{p}\">\n  </form>\n  <main>\n    <h1>Results for {p}</h1>\n{result}\n  </main>\n  <footer>Rendered in {ms} ms</footer>\n</body>\n</html>\n",
                token = dice.hex(32),
                ms = 3 + dice.below(140),
            );
            let headers = vec![
                ("content-type", "text/html; charset=utf-8".to_string()),
                ("set-cookie", format!("sid={}; Path=/", dice.hex(24))),
            ];
            (p, Reply { status: 200, headers, body })
        })
        .collect();
    Set {
        name: "html over many lines",
        exchanges,
        odd,
    }
}

/// A sign-in API that answers on one line and always with 401. For one name, which exists, the
/// message blames the password alone.
pub fn json_line() -> Set {
    let mut dice = Dice(23);
    let payloads = words(&mut dice, &["user", "error", "name", "root"], 500);
    let odd = payloads[77].clone();
    let exchanges = payloads
        .into_iter()
        .map(|p| {
            let message = if p == odd {
                "The password is wrong"
            } else {
                "The name or the password is wrong"
            };
            let body = format!(
                "{{\"ok\":false,\"error\":{{\"code\":\"sign_in\",\"message\":\"{message}\"}},\"user\":\"{p}\",\"left\":{left},\"trace\":\"{trace}\",\"took\":{took}}}",
                left = 3 + dice.below(40),
                trace = dice.hex(16),
                took = 1 + dice.below(2000),
            );
            let headers = vec![("content-type", "application/json".to_string())];
            (p, Reply { status: 401, headers, body })
        })
        .collect();
    Set {
        name: "json on one line",
        exchanges,
        odd,
    }
}

/// Orders 1 to 1000 of an API, each somebody's, with its own amount, note and number of lines;
/// the number comes back alone and inside other values. One order is not public.
pub fn numbers() -> Set {
    let mut dice = Dice(37);
    let odd = 618;
    let exchanges = (1..=1000)
        .map(|n: u32| {
            let lines: Vec<String> = (0..1 + dice.below(5))
                .map(|_| {
                    format!(
                        "{{\"sku\":\"{}\",\"count\":{},\"price\":{}.{:02}}}",
                        dice.hex(8),
                        1 + dice.below(9),
                        1 + dice.below(300),
                        dice.below(100),
                    )
                })
                .collect();
            let note: Vec<String> = (0..dice.below(12)).map(|_| word(&mut dice)).collect();
            let body = format!(
                "{{\"id\":{n},\"ref\":\"ORD-{n:06}\",\"owner\":\"{first} {last}\",\"visibility\":\"{visibility}\",\"state\":\"{state}\",\"lines\":[{lines}],\"note\":\"{note}\",\"self\":\"/api/orders/{n}\",\"next\":\"/api/orders/{next}\"}}",
                first = title_case(&word(&mut dice)),
                last = title_case(&word(&mut dice)),
                visibility = if n == odd { "staff" } else { "owner" },
                state = dice.pick(&["paid", "paid", "sent", "sent", "sent", "open", "returned"]),
                lines = lines.join(","),
                note = note.join(" "),
                next = n + 1,
            );
            let headers = vec![("content-type", "application/json".to_string())];
            (n.to_string(), Reply { status: 200, headers, body })
        })
        .collect();
    Set {
        name: "numbers 1 to 1000",
        exchanges,
        odd: odd.to_string(),
    }
}

/// Kept aside while the ranking was built, and run on it once it was done. Names tried on a site
/// whose pages are one line of HTML each: seven in ten are its "not here" page, sent with 200;
/// three in ten are refused with 403; one, sent with 200 too, is an old sign-in page.
pub fn held_out() -> Set {
    let mut dice = Dice(53);
    let payloads = words(
        &mut dice,
        &["login", "home", "page", "id", "admin", "help"],
        800,
    );
    let odd = payloads[533].clone();
    let exchanges = payloads
        .into_iter()
        .map(|p| {
            let advert = dice.pick(&["Spring sale", "Free delivery", "New in: lamps", "Gift cards"]);
            let nonce = dice.hex(20);
            let refused = p != odd && dice.below(10) < 3;
            let (status, title, main) = if refused {
                (403, "Refused", format!("<h1>Refused</h1><p>You may not open /{p}.</p><small>Case {}</small>", dice.hex(10)))
            } else if p == odd {
                (200, "Shop", "<h1>Staff</h1><form method=\"post\"><input name=\"pin\"><button>Open</button></form>".to_string())
            } else {
                (200, "Shop", format!("<h1>Not here</h1><p>There is no /{p} in this shop.</p><p>You may like {} or {}.</p>", word(&mut dice), word(&mut dice)))
            };
            let body = format!(
                "<!doctype html><html><head><title>{title}</title><script nonce=\"{nonce}\">var a=1;var b=[1,2,3];track(\"{nonce}\");</script><style>body{{margin:0;color:#222}}h1{{font-size:2em;margin:1em}}</style></head><body><aside>{advert}</aside><nav><a href=\"/home\">home</a><a href=\"/help\">help</a><a href=\"/login\">login</a></nav>{main}<footer>Page {}</footer></body></html>",
                dice.below(100_000),
            );
            let headers = vec![("content-type", "text/html".to_string())];
            (p, Reply { status, headers, body })
        })
        .collect();
    Set {
        name: "held out: names on a one-line site",
        exchanges,
        odd,
    }
}

#[test]
fn each_set_is_the_same_every_time_and_holds_its_odd_payload_once() {
    for make in [html_lines, json_line, numbers, held_out] {
        let set = make();
        assert_eq!(set, make());
        let of_odd = set.exchanges.iter().filter(|(p, _)| *p == set.odd).count();
        assert_eq!(of_odd, 1, "{}", set.name);
        let mut bodies: Vec<&str> = set.exchanges.iter().map(|(_, r)| &*r.body).collect();
        bodies.sort_unstable();
        bodies.dedup();
        assert_eq!(
            bodies.len(),
            set.exchanges.len(),
            "{}: no two alike",
            set.name
        );
    }
}
