// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Zero-significant-whitespace lexer and recursive-descent parser for canonical `C1t_cc` `.aion`.

use crate::{
    AionDiagnostic, Expr, ExternCppNode, FnNode, MAX_AST_DEPTH, MAX_BYTE_LIT_LEN, Param,
    Provenance, ScalarLit, TopNode, Type,
};

const VALID_EFFECTS: &[&str] = &[
    "arena.alloc",
    "clock.read",
    "device.dispatch",
    "ffi.external",
    "io.fs",
    "io.net",
    "mem.arg_mut",
    "pure",
    "state.ephemeral",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    At,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Lt,
    Gt,
    Comma,
    Semi,
    Colon,
    ColonColon,
    Arrow,
    Eq,
    Ident(String),
    StringLit(String),
    ByteLit(Vec<u8>),
    IntLit(String),
    FloatLit(String),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    pos: usize,
}

fn diag(error_code: &str, node_id: &str, detail: serde_json::Value, repair: &str) -> AionDiagnostic {
    AionDiagnostic {
        error_code: error_code.to_string(),
        node_id: node_id.to_string(),
        violated_clause_idx: -1,
        minimal_counterexample_inputs: detail,
        suggested_ast_repair_op: repair.to_string(),
    }
}

fn lex(src: &str) -> Result<Vec<Token>, AionDiagnostic> {
    if src.starts_with('\u{FEFF}') {
        return Err(diag(
            "INVALID_BOM",
            "",
            serde_json::json!({"offset": 0}),
            "remove_utf8_bom",
        ));
    }

    let bytes = src.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\t' {
            return Err(diag(
                "INVALID_WHITESPACE_TAB",
                "",
                serde_json::json!({"offset": idx}),
                "replace_tab_with_two_spaces",
            ));
        }
        if b == b'\r' {
            return Err(diag(
                "INVALID_WHITESPACE_CRLF",
                "",
                serde_json::json!({"offset": idx}),
                "normalize_crlf_to_lf",
            ));
        }
    }

    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Skip insignificant ASCII space and LF.
        if b == b' ' || b == b'\n' {
            i += 1;
            continue;
        }

        // Skip single-line comments `// ...`.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let start = i;
        match b {
            b'@' => {
                tokens.push(Token { kind: TokenKind::At, pos: start });
                i += 1;
            }
            b'(' => {
                tokens.push(Token { kind: TokenKind::LParen, pos: start });
                i += 1;
            }
            b')' => {
                tokens.push(Token { kind: TokenKind::RParen, pos: start });
                i += 1;
            }
            b'{' => {
                tokens.push(Token { kind: TokenKind::LBrace, pos: start });
                i += 1;
            }
            b'}' => {
                tokens.push(Token { kind: TokenKind::RBrace, pos: start });
                i += 1;
            }
            b'[' => {
                tokens.push(Token { kind: TokenKind::LBracket, pos: start });
                i += 1;
            }
            b']' => {
                tokens.push(Token { kind: TokenKind::RBracket, pos: start });
                i += 1;
            }
            b'<' => {
                tokens.push(Token { kind: TokenKind::Lt, pos: start });
                i += 1;
            }
            b'>' => {
                tokens.push(Token { kind: TokenKind::Gt, pos: start });
                i += 1;
            }
            b',' => {
                tokens.push(Token { kind: TokenKind::Comma, pos: start });
                i += 1;
            }
            b';' => {
                tokens.push(Token { kind: TokenKind::Semi, pos: start });
                i += 1;
            }
            b'=' => {
                tokens.push(Token { kind: TokenKind::Eq, pos: start });
                i += 1;
            }
            b':' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    tokens.push(Token { kind: TokenKind::ColonColon, pos: start });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Colon, pos: start });
                    i += 1;
                }
            }
            b'-' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    tokens.push(Token { kind: TokenKind::Arrow, pos: start });
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    let (tok, next) = lex_number(src, i)?;
                    tokens.push(Token { kind: tok, pos: start });
                    i = next;
                } else if i + 4 <= bytes.len() && &bytes[i..i + 4] == b"-inf" {
                    let after = i + 4;
                    if after == bytes.len()
                        || (!bytes[after].is_ascii_alphanumeric()
                            && bytes[after] != b'_'
                            && bytes[after] != b'.')
                    {
                        tokens.push(Token {
                            kind: TokenKind::FloatLit("-inf".to_string()),
                            pos: start,
                        });
                        i = after;
                    } else {
                        return Err(diag(
                            "INVALID_TOKEN",
                            "",
                            serde_json::json!({"offset": start, "char": "-"}),
                            "fix_syntax",
                        ));
                    }
                } else {
                    return Err(diag(
                        "INVALID_TOKEN",
                        "",
                        serde_json::json!({"offset": start, "char": "-"}),
                        "fix_syntax",
                    ));
                }
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                let (decoded, next) = lex_byte_lit(src, i)?;
                tokens.push(Token { kind: TokenKind::ByteLit(decoded), pos: start });
                i = next;
            }
            b'"' => {
                let (s, next) = lex_string_lit(src, i)?;
                tokens.push(Token { kind: TokenKind::StringLit(s), pos: start });
                i = next;
            }
            c if c.is_ascii_digit() => {
                let (tok, next) = lex_number(src, i)?;
                tokens.push(Token { kind: tok, pos: start });
                i = next;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                i += 1;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        i += 1;
                    } else if ch == b'.'
                        && i + 1 < bytes.len()
                        && (bytes[i + 1].is_ascii_alphabetic()
                            || bytes[i + 1] == b'_'
                            || bytes[i + 1].is_ascii_digit())
                    {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let ident = src[start..i].to_string();
                tokens.push(Token { kind: TokenKind::Ident(ident), pos: start });
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(diag(
                    "INVALID_TOKEN",
                    "",
                    serde_json::json!({"offset": start, "char": ch.to_string()}),
                    "fix_syntax",
                ));
            }
        }
    }

    tokens.push(Token { kind: TokenKind::Eof, pos: bytes.len() });
    Ok(tokens)
}

fn lex_number(src: &str, start: usize) -> Result<(TokenKind, usize), AionDiagnostic> {
    let bytes = src.as_bytes();
    let mut i = start;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }

    // Support hex literals like 0x7fc00000 (used for exact NaN bit patterns).
    if i + 2 <= bytes.len() && bytes[i] == b'0' && bytes[i + 1] == b'x' {
        i += 2;
        let hex_start = i;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        if i == hex_start {
            return Err(diag(
                "INVALID_NUMBER",
                "",
                serde_json::json!({"offset": start}),
                "fix_hex_literal",
            ));
        }
        return Ok((TokenKind::IntLit(src[start..i].to_string()), i));
    }

    let digit_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digit_start {
        return Err(diag(
            "INVALID_NUMBER",
            "",
            serde_json::json!({"offset": start}),
            "fix_number_literal",
        ));
    }

    let mut is_float = false;
    if i < bytes.len() && bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
        is_float = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }

    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        is_float = true;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return Err(diag(
                "INVALID_NUMBER",
                "",
                serde_json::json!({"offset": start}),
                "fix_float_exponent",
            ));
        }
    }

    let text = src[start..i].to_string();
    if is_float {
        Ok((TokenKind::FloatLit(text), i))
    } else {
        Ok((TokenKind::IntLit(text), i))
    }
}

fn lex_string_lit(src: &str, start: usize) -> Result<(String, usize), AionDiagnostic> {
    let bytes = src.as_bytes();
    let mut i = start + 1; // skip opening '"'
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok((out, i + 1));
        }
        if b == b'\n' || b == b'\r' || b == b'\t' {
            return Err(diag(
                "INVALID_STRING_CHAR",
                "",
                serde_json::json!({"offset": i}),
                "escape_control_char",
            ));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(diag(
                    "UNTERMINATED_STRING",
                    "",
                    serde_json::json!({"offset": start}),
                    "close_string_literal",
                ));
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => {
                    return Err(diag(
                        "INVALID_STRING_ESCAPE",
                        "",
                        serde_json::json!({"offset": i, "escape": (other as char).to_string()}),
                        "use_canonical_escape",
                    ));
                }
            }
            i += 1;
        } else {
            let ch = src[i..].chars().next().ok_or_else(|| {
                diag(
                    "UNTERMINATED_STRING",
                    "",
                    serde_json::json!({"offset": start}),
                    "close_string_literal",
                )
            })?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    Err(diag(
        "UNTERMINATED_STRING",
        "",
        serde_json::json!({"offset": start}),
        "close_string_literal",
    ))
}

fn lex_byte_lit(src: &str, start: usize) -> Result<(Vec<u8>, usize), AionDiagnostic> {
    let bytes = src.as_bytes();
    let mut i = start + 2; // skip b"
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            if out.len() > MAX_BYTE_LIT_LEN {
                return Err(diag(
                    "BYTELIT_TOO_LONG",
                    "",
                    serde_json::json!({"len": out.len(), "max": MAX_BYTE_LIT_LEN}),
                    "split_or_externalize_bytes",
                ));
            }
            return Ok((out, i + 1));
        }
        if b == b'\n' || b == b'\r' || b == b'\t' {
            return Err(diag(
                "BYTELIT_RAW_CONTROL",
                "",
                serde_json::json!({"offset": i, "byte": b}),
                "use_canonical_escape",
            ));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(diag(
                    "UNTERMINATED_BYTELIT",
                    "",
                    serde_json::json!({"offset": start}),
                    "close_bytelit",
                ));
            }
            match bytes[i] {
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'x' => {
                    if i + 2 >= bytes.len() {
                        return Err(diag(
                            "BYTELIT_INVALID_HEX",
                            "",
                            serde_json::json!({"offset": i}),
                            "use_two_lowercase_hex_digits",
                        ));
                    }
                    let h1 = bytes[i + 1];
                    let h2 = bytes[i + 2];
                    if !is_lower_hex(h1) || !is_lower_hex(h2) {
                        return Err(diag(
                            "BYTELIT_NONCANONICAL_HEX",
                            "",
                            serde_json::json!({"offset": i}),
                            "use_lowercase_hex_digits",
                        ));
                    }
                    let val = (hex_val(h1) << 4) | hex_val(h2);
                    // Reject non-canonical \x escapes for bytes that have a shorter canonical form.
                    if matches!(val, b'\n' | b'\r' | b'\t' | b'"' | b'\\')
                        || (0x20..=0x7e).contains(&val)
                    {
                        return Err(diag(
                            "BYTELIT_NONCANONICAL_ESCAPE",
                            "",
                            serde_json::json!({"offset": i, "byte": val}),
                            "use_canonical_bytelit_spelling",
                        ));
                    }
                    out.push(val);
                    i += 3;
                }
                other => {
                    return Err(diag(
                        "BYTELIT_INVALID_ESCAPE",
                        "",
                        serde_json::json!({"offset": i, "escape": (other as char).to_string()}),
                        "use_canonical_escape",
                    ));
                }
            }
        } else if (0x20..=0x7e).contains(&b) {
            out.push(b);
            i += 1;
        } else {
            return Err(diag(
                "BYTELIT_NON_ASCII_RAW",
                "",
                serde_json::json!({"offset": i, "byte": b}),
                "encode_byte_as_hex_escape",
            ));
        }

        if out.len() > MAX_BYTE_LIT_LEN {
            return Err(diag(
                "BYTELIT_TOO_LONG",
                "",
                serde_json::json!({"max": MAX_BYTE_LIT_LEN}),
                "split_or_externalize_bytes",
            ));
        }
    }

    Err(diag(
        "UNTERMINATED_BYTELIT",
        "",
        serde_json::json!({"offset": start}),
        "close_bytelit",
    ))
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn hex_val(b: u8) -> u8 {
    if b.is_ascii_digit() {
        b - b'0'
    } else {
        10 + (b - b'a')
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    cur_node_id: String,
}

#[derive(Default)]
struct NodeAttrs {
    epoch: Option<u32>,
    intent: Option<String>,
    provenance: Option<Provenance>,
    effects: Option<Vec<String>>,
    fp: Option<String>,
}

enum BlockItem {
    Let {
        name: String,
        is_mut: bool,
        ty: Type,
        val: Expr,
    },
    Stmt(Expr),
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            cur_node_id: String::new(),
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_ahead_kind(&self, offset: usize) -> &TokenKind {
        let idx = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[idx].kind
    }

    fn next(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err(&self, code: &str, msg: &str, repair: &str) -> AionDiagnostic {
        diag(
            code,
            &self.cur_node_id,
            serde_json::json!({"offset": self.peek().pos, "msg": msg}),
            repair,
        )
    }

    fn expect(&mut self, expected: &TokenKind, repair: &str) -> Result<Token, AionDiagnostic> {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            self.next();
            Ok(tok)
        } else {
            Err(self.err(
                "UNEXPECTED_TOKEN",
                &format!("expected {expected:?}, got {:?}", tok.kind),
                repair,
            ))
        }
    }

    fn expect_ident(&mut self) -> Result<String, AionDiagnostic> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Ident(s) => Ok(s),
            other => Err(diag(
                "EXPECTED_IDENT",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                "insert_identifier",
            )),
        }
    }

    fn expect_string(&mut self) -> Result<String, AionDiagnostic> {
        let tok = self.next();
        match tok.kind {
            TokenKind::StringLit(s) => Ok(s),
            other => Err(diag(
                "EXPECTED_STRING",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                "insert_string_literal",
            )),
        }
    }

    fn expect_u32(&mut self) -> Result<u32, AionDiagnostic> {
        let tok = self.next();
        match tok.kind {
            TokenKind::IntLit(s) => s.parse::<u32>().map_err(|_| {
                diag(
                    "INVALID_INTEGER",
                    &self.cur_node_id,
                    serde_json::json!({"offset": tok.pos, "value": s}),
                    "use_valid_u32",
                )
            }),
            other => Err(diag(
                "EXPECTED_INTEGER",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                "insert_u32",
            )),
        }
    }

    fn check_depth(&self, depth: usize) -> Result<(), AionDiagnostic> {
        if depth > MAX_AST_DEPTH {
            Err(self.err(
                "AST_DEPTH_EXCEEDED",
                &format!("AST nesting depth {depth} exceeds MAX_AST_DEPTH={MAX_AST_DEPTH}"),
                "flatten_nested_expr",
            ))
        } else {
            Ok(())
        }
    }

    fn parse_module(&mut self) -> Result<Vec<TopNode>, AionDiagnostic> {
        let mut nodes = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::Eof) {
            self.cur_node_id.clear();
            let attrs = self.parse_attrs()?;
            match self.peek_kind() {
                TokenKind::Ident(kw) if kw == "fn" => {
                    nodes.push(TopNode::Fn(self.parse_fn(attrs)?));
                }
                TokenKind::Ident(kw) if kw == "extern" => {
                    nodes.push(TopNode::ExternCpp(self.parse_extern(attrs)?));
                }
                other => {
                    return Err(self.err(
                        "EXPECTED_TOP_DECL",
                        &format!("expected 'fn' or 'extern', got {other:?}"),
                        "add_fn_or_extern_decl",
                    ));
                }
            }
        }
        Ok(nodes)
    }

    fn parse_attrs(&mut self) -> Result<NodeAttrs, AionDiagnostic> {
        let mut attrs = NodeAttrs::default();
        while matches!(self.peek_kind(), TokenKind::At) {
            self.next(); // consume '@'
            let name = self.expect_ident()?;
            self.expect(&TokenKind::LParen, "add_attr_lparen")?;
            match name.as_str() {
                "epoch" => {
                    if attrs.epoch.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @epoch", "remove_duplicate_attr"));
                    }
                    let e = self.expect_u32()?;
                    if e < 1 {
                        return Err(self.err("INVALID_EPOCH", "@epoch must be >= 1", "set_epoch_ge_1"));
                    }
                    attrs.epoch = Some(e);
                }
                "intent" => {
                    if attrs.intent.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @intent", "remove_duplicate_attr"));
                    }
                    attrs.intent = Some(self.expect_string()?);
                }
                "provenance" => {
                    if attrs.provenance.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @provenance", "remove_duplicate_attr"));
                    }
                    let author = self.parse_ident_or_string()?;
                    self.expect(&TokenKind::Comma, "add_comma")?;
                    let epoch = self.expect_u32()?;
                    self.expect(&TokenKind::Comma, "add_comma")?;
                    let tool = self.parse_ident_or_string()?;
                    attrs.provenance = Some(Provenance { author, epoch, tool });
                }
                "effects" => {
                    if attrs.effects.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @effects", "remove_duplicate_attr"));
                    }
                    let mut list = Vec::new();
                    if matches!(self.peek_kind(), TokenKind::RParen) {
                        return Err(self.err(
                            "INVALID_EFFECTS",
                            "@effects cannot be empty",
                            "declare_at_least_one_effect",
                        ));
                    }
                    loop {
                        let eff = self.expect_ident()?;
                        if !VALID_EFFECTS.contains(&eff.as_str()) {
                            return Err(self.err(
                                "UNKNOWN_EFFECT",
                                &format!("unknown effect '{eff}'"),
                                "use_closed_lattice_effect",
                            ));
                        }
                        list.push(eff);
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.next();
                            if matches!(self.peek_kind(), TokenKind::RParen) {
                                return Err(self.err(
                                    "TRAILING_COMMA",
                                    "trailing comma forbidden in @effects",
                                    "remove_trailing_comma",
                                ));
                            }
                        } else {
                            break;
                        }
                    }
                    list.sort();
                    list.dedup();
                    if list.len() > 1 && list.iter().any(|e| e == "pure") {
                        return Err(self.err(
                            "INVALID_EFFECTS",
                            "'pure' is exclusive and cannot be combined with other effects",
                            "remove_pure_from_effects",
                        ));
                    }
                    attrs.effects = Some(list);
                }
                "fp" => {
                    if attrs.fp.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @fp", "remove_duplicate_attr"));
                    }
                    let mode = self.expect_ident()?;
                    if mode != "strict" && mode != "reassociative" {
                        return Err(self.err(
                            "INVALID_FP_MODE",
                            &format!("invalid @fp mode '{mode}'"),
                            "use_strict_or_reassociative",
                        ));
                    }
                    attrs.fp = Some(mode);
                }
                other => {
                    return Err(self.err(
                        "UNKNOWN_ATTR",
                        &format!("unknown attribute '@{other}'"),
                        "remove_unknown_attr",
                    ));
                }
            }
            self.expect(&TokenKind::RParen, "add_attr_rparen")?;
        }
        Ok(attrs)
    }

    fn parse_ident_or_string(&mut self) -> Result<String, AionDiagnostic> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Ident(s) | TokenKind::StringLit(s) => Ok(s),
            other => Err(diag(
                "EXPECTED_IDENT_OR_STRING",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                "insert_identifier_or_string",
            )),
        }
    }

    fn parse_params(&mut self) -> Result<Vec<Param>, AionDiagnostic> {
        self.expect(&TokenKind::LParen, "add_param_lparen")?;
        let mut params = Vec::new();
        if matches!(self.peek_kind(), TokenKind::RParen) {
            self.next();
            return Ok(params);
        }
        loop {
            let name = self.expect_ident()?;
            self.expect(&TokenKind::Colon, "add_param_colon")?;
            let ty = self.parse_type(1)?;
            params.push(Param { name, ty });
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.next();
                if matches!(self.peek_kind(), TokenKind::RParen) {
                    return Err(self.err(
                        "TRAILING_COMMA",
                        "trailing comma forbidden in parameter list",
                        "remove_trailing_comma",
                    ));
                }
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "add_param_rparen")?;
        Ok(params)
    }

    fn parse_output_param(&mut self) -> Result<Param, AionDiagnostic> {
        self.expect(&TokenKind::Arrow, "add_return_arrow")?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "add_return_colon")?;
        let ty = self.parse_type(1)?;
        Ok(Param { name, ty })
    }

    fn parse_fn(&mut self, attrs: NodeAttrs) -> Result<FnNode, AionDiagnostic> {
        self.next(); // consume 'fn'
        let id = self.expect_ident()?;
        self.cur_node_id = id.clone();

        let lang_epoch = attrs.epoch.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @epoch", "add_epoch_attr")
        })?;
        let intent = attrs.intent.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @intent", "add_intent_attr")
        })?;
        let provenance = attrs.provenance.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @provenance", "add_provenance_attr")
        })?;
        let effects = attrs.effects.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @effects", "add_effects_attr")
        })?;
        let fp = attrs.fp.unwrap_or_else(|| "strict".to_string());

        let inputs = self.parse_params()?;
        let output = self.parse_output_param()?;
        self.expect(&TokenKind::LBrace, "add_fn_lbrace")?;
        let body = self.parse_block_contents(1)?;
        self.expect(&TokenKind::RBrace, "add_fn_rbrace")?;

        Ok(FnNode {
            lang_epoch,
            id,
            intent,
            provenance,
            effects,
            fp,
            inputs,
            output,
            body,
        })
    }

    fn parse_extern(&mut self, attrs: NodeAttrs) -> Result<ExternCppNode, AionDiagnostic> {
        self.next(); // consume 'extern'
        let abi = self.expect_string()?;

        let kw_lib = self.expect_ident()?;
        if kw_lib != "lib" {
            return Err(self.err("EXPECTED_LIB", "expected 'lib(...)'", "add_lib_clause"));
        }
        self.expect(&TokenKind::LParen, "add_lparen")?;
        let lib_id = self.parse_ident_or_string()?;
        self.expect(&TokenKind::Comma, "add_comma")?;
        let semver = self.expect_string()?;
        self.expect(&TokenKind::RParen, "add_rparen")?;

        let kw_sym = self.expect_ident()?;
        if kw_sym != "sym" {
            return Err(self.err("EXPECTED_SYM", "expected 'sym(...)'", "add_sym_clause"));
        }
        self.expect(&TokenKind::LParen, "add_lparen")?;
        let symbol = self.expect_string()?;
        self.expect(&TokenKind::RParen, "add_rparen")?;

        let kw_tr = self.expect_ident()?;
        if kw_tr != "trampoline" {
            return Err(self.err(
                "EXPECTED_TRAMPOLINE",
                "expected 'trampoline(...)'",
                "add_trampoline_clause",
            ));
        }
        self.expect(&TokenKind::LParen, "add_lparen")?;
        let trampoline = self.parse_ident_or_string()?;
        self.expect(&TokenKind::RParen, "add_rparen")?;

        let mut mxcsr_guard = true;
        let mut vzeroupper = true;
        loop {
            match self.peek_kind() {
                TokenKind::Ident(kw) if kw == "mxcsr_guard" => {
                    self.next();
                    self.expect(&TokenKind::LParen, "add_lparen")?;
                    mxcsr_guard = self.parse_bool_ident()?;
                    self.expect(&TokenKind::RParen, "add_rparen")?;
                }
                TokenKind::Ident(kw) if kw == "vzeroupper" => {
                    self.next();
                    self.expect(&TokenKind::LParen, "add_lparen")?;
                    vzeroupper = self.parse_bool_ident()?;
                    self.expect(&TokenKind::RParen, "add_rparen")?;
                }
                _ => break,
            }
        }

        let kw_fn = self.expect_ident()?;
        if kw_fn != "fn" {
            return Err(self.err("EXPECTED_FN", "expected 'fn' in extern declaration", "add_fn_kw"));
        }
        let id = self.expect_ident()?;
        self.cur_node_id = id.clone();

        let lang_epoch = attrs.epoch.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @epoch", "add_epoch_attr")
        })?;
        let intent = attrs.intent.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @intent", "add_intent_attr")
        })?;
        let provenance = attrs.provenance.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @provenance", "add_provenance_attr")
        })?;
        let effects = attrs.effects.ok_or_else(|| {
            self.err("MISSING_ATTR", "missing required @effects", "add_effects_attr")
        })?;
        if !effects.iter().any(|e| e == "ffi.external") {
            return Err(self.err(
                "MISSING_FFI_EFFECT",
                "extern node must declare 'ffi.external' effect",
                "add_ffi_external_effect",
            ));
        }

        let inputs = self.parse_params()?;
        let output = self.parse_output_param()?;
        self.expect(&TokenKind::Semi, "add_trailing_semicolon")?;

        Ok(ExternCppNode {
            lang_epoch,
            id,
            intent,
            provenance,
            effects,
            abi,
            lib_id,
            semver,
            symbol,
            trampoline,
            mxcsr_guard,
            vzeroupper,
            inputs,
            output,
        })
    }

    fn parse_bool_ident(&mut self) -> Result<bool, AionDiagnostic> {
        let s = self.expect_ident()?;
        match s.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(self.err("EXPECTED_BOOL", "expected 'true' or 'false'", "use_bool_literal")),
        }
    }

    fn parse_type(&mut self, depth: usize) -> Result<Type, AionDiagnostic> {
        self.check_depth(depth)?;
        let name = self.expect_ident()?;
        match name.as_str() {
            "u8" => Ok(Type::U8),
            "u16" => Ok(Type::U16),
            "u32" => Ok(Type::U32),
            "u64" => Ok(Type::U64),
            "i8" => Ok(Type::I8),
            "i16" => Ok(Type::I16),
            "i32" => Ok(Type::I32),
            "i64" => Ok(Type::I64),
            "f16" => Ok(Type::F16),
            "bf16" => Ok(Type::Bf16),
            "f32" => Ok(Type::F32),
            "f64" => Ok(Type::F64),
            "bool" => Ok(Type::Bool),
            "unit" => Ok(Type::Unit),
            "Array" => {
                self.expect(&TokenKind::Lt, "add_array_lt")?;
                let elem = self.parse_type(depth + 1)?;
                self.expect(&TokenKind::Comma, "add_array_comma")?;
                let len = self.expect_u32()?;
                self.expect(&TokenKind::Gt, "add_array_gt")?;
                Ok(Type::Array {
                    elem: Box::new(elem),
                    len,
                })
            }
            "Slice" => {
                self.expect(&TokenKind::Lt, "add_slice_lt")?;
                let elem = self.parse_type(depth + 1)?;
                self.expect(&TokenKind::Gt, "add_slice_gt")?;
                Ok(Type::Slice {
                    elem: Box::new(elem),
                })
            }
            "SliceMut" => {
                self.expect(&TokenKind::Lt, "add_slicemut_lt")?;
                let elem = self.parse_type(depth + 1)?;
                self.expect(&TokenKind::Gt, "add_slicemut_gt")?;
                Ok(Type::SliceMut {
                    elem: Box::new(elem),
                })
            }
            _ => Ok(Type::Named(name)),
        }
    }

    fn parse_block_contents(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.check_depth(depth)?;
        let mut items: Vec<BlockItem> = Vec::new();
        let mut tail: Option<Expr> = None;

        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Ident(kw) if kw == "let" => {
                    self.next(); // consume 'let'
                    let is_mut = if matches!(self.peek_kind(), TokenKind::Ident(k) if k == "mut") {
                        self.next();
                        true
                    } else {
                        false
                    };
                    let name = self.expect_ident()?;
                    self.expect(&TokenKind::Colon, "add_let_colon")?;
                    let ty = self.parse_type(depth + 1)?;
                    self.expect(&TokenKind::Eq, "add_let_eq")?;
                    let val = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Semi, "add_let_semicolon")?;
                    items.push(BlockItem::Let {
                        name,
                        is_mut,
                        ty,
                        val,
                    });
                }
                TokenKind::Ident(kw) if kw == "return" => {
                    self.next(); // consume 'return'
                    let val = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Semi, "add_return_semicolon")?;
                    items.push(BlockItem::Stmt(Expr::Return(Box::new(val))));
                }
                _ => {
                    let expr = self.parse_expr(depth + 1)?;
                    if matches!(self.peek_kind(), TokenKind::Semi) {
                        self.next();
                        items.push(BlockItem::Stmt(expr));
                    } else if matches!(self.peek_kind(), TokenKind::RBrace) {
                        tail = Some(expr);
                        break;
                    } else if matches!(expr, Expr::If { .. }) {
                        // Allow brace-delimited `if` statements without mandatory trailing `;`.
                        items.push(BlockItem::Stmt(expr));
                    } else {
                        return Err(self.err(
                            "EXPECTED_SEMI_OR_RBRACE",
                            "expected ';' or '}' after statement/expression",
                            "add_semicolon",
                        ));
                    }
                }
            }
        }

        // Fold items right-to-left into nested Let / Seq / tail without stack growth on flat blocks.
        let mut acc: Option<Expr> = tail;
        let mut pending_stmts: Vec<Expr> = Vec::new();

        while let Some(item) = items.pop() {
            match item {
                BlockItem::Stmt(stmt) => {
                    pending_stmts.push(stmt);
                }
                BlockItem::Let {
                    name,
                    is_mut,
                    ty,
                    val,
                } => {
                    let body = flush_block(&mut pending_stmts, acc.take());
                    acc = Some(Expr::Let {
                        name,
                        is_mut,
                        ty,
                        val: Box::new(val),
                        body: Box::new(body),
                    });
                }
            }
        }

        Ok(flush_block(&mut pending_stmts, acc))
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.check_depth(depth)?;
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::ByteLit(bytes) => {
                self.next();
                Ok(Expr::ByteLit(bytes))
            }
            TokenKind::LBrace => {
                self.next();
                let expr = self.parse_block_contents(depth + 1)?;
                self.expect(&TokenKind::RBrace, "add_rbrace")?;
                Ok(expr)
            }
            TokenKind::LParen => {
                let mut paren_depth = depth;
                let mut rparen_count = 0usize;
                while matches!(self.peek_kind(), TokenKind::LParen) {
                    paren_depth += 1;
                    self.check_depth(paren_depth)?;
                    self.next();
                    rparen_count += 1;
                }
                let expr = self.parse_expr(paren_depth)?;
                for _ in 0..rparen_count {
                    self.expect(&TokenKind::RParen, "add_rparen")?;
                }
                Ok(expr)
            }
            TokenKind::Ident(ident) => {
                if ident == "unit" {
                    self.next();
                    return Ok(Expr::Unit);
                }
                if ident == "true" {
                    self.next();
                    return Ok(Expr::Lit(ScalarLit::Bool(true)));
                }
                if ident == "false" {
                    self.next();
                    return Ok(Expr::Lit(ScalarLit::Bool(false)));
                }
                if ident == "return" {
                    self.next();
                    let val = self.parse_expr(depth + 1)?;
                    return Ok(Expr::Return(Box::new(val)));
                }
                if ident == "if" {
                    self.next();
                    self.expect(&TokenKind::LParen, "add_if_lparen")?;
                    let cond = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::RParen, "add_if_rparen")?;
                    self.expect(&TokenKind::LBrace, "add_if_then_lbrace")?;
                    let then_branch = self.parse_block_contents(depth + 1)?;
                    self.expect(&TokenKind::RBrace, "add_if_then_rbrace")?;
                    let else_branch =
                        if matches!(self.peek_kind(), TokenKind::Ident(k) if k == "else") {
                            self.next();
                            self.expect(&TokenKind::LBrace, "add_if_else_lbrace")?;
                            let eb = self.parse_block_contents(depth + 1)?;
                            self.expect(&TokenKind::RBrace, "add_if_else_rbrace")?;
                            Some(Box::new(eb))
                        } else {
                            None
                        };
                    return Ok(Expr::If {
                        cond: Box::new(cond),
                        then_branch: Box::new(then_branch),
                        else_branch,
                    });
                }
                if ident == "slice" && matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
                    self.next(); // consume 'slice'
                    self.next(); // consume '('
                    let base = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Comma, "add_comma")?;
                    let offset = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Comma, "add_comma")?;
                    let len = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Comma, "add_comma")?;
                    let mut_kw = self.expect_ident()?;
                    if mut_kw != "mut" {
                        return Err(self.err(
                            "EXPECTED_MUT_FLAG",
                            "expected 'mut=true' or 'mut=false' in slice(...)",
                            "add_mut_flag",
                        ));
                    }
                    self.expect(&TokenKind::Eq, "add_eq")?;
                    let is_mut = self.parse_bool_ident()?;
                    self.expect(&TokenKind::RParen, "add_slice_rparen")?;
                    let elem_type = if matches!(self.peek_kind(), TokenKind::Colon) {
                        self.next();
                        Some(self.parse_type(depth + 1)?)
                    } else {
                        None
                    };
                    return Ok(Expr::SliceView {
                        base: Box::new(base),
                        offset: Box::new(offset),
                        len: Box::new(len),
                        is_mut,
                        elem_type,
                    });
                }
                if ident == "alu" && matches!(self.peek_ahead_kind(1), TokenKind::ColonColon) {
                    self.next(); // consume 'alu'
                    self.next(); // consume '::'
                    let op = self.expect_ident()?;
                    self.expect(&TokenKind::Lt, "add_alu_lt")?;
                    let ty = self.parse_type(depth + 1)?;
                    self.expect(&TokenKind::Gt, "add_alu_gt")?;
                    let args = self.parse_arg_list(depth + 1)?;
                    let mut overflow = None;
                    let mut rounding = None;
                    if matches!(self.peek_kind(), TokenKind::LBracket) {
                        self.next();
                        if matches!(self.peek_kind(), TokenKind::RBracket) {
                            return Err(self.err(
                                "EMPTY_ALU_ATTRS",
                                "empty '[]' on alu op",
                                "remove_empty_brackets",
                            ));
                        }
                        loop {
                            let key = self.expect_ident()?;
                            self.expect(&TokenKind::Eq, "add_eq")?;
                            let val = self.expect_ident()?;
                            match key.as_str() {
                                "rounding" => {
                                    if rounding.is_some() {
                                        return Err(self.err(
                                            "DUPLICATE_KEY",
                                            "duplicate 'rounding' attr",
                                            "remove_duplicate_key",
                                        ));
                                    }
                                    rounding = Some(val);
                                }
                                "overflow" => {
                                    if overflow.is_some() {
                                        return Err(self.err(
                                            "DUPLICATE_KEY",
                                            "duplicate 'overflow' attr",
                                            "remove_duplicate_key",
                                        ));
                                    }
                                    overflow = Some(val);
                                }
                                _ => {
                                    return Err(self.err(
                                        "UNKNOWN_ALU_ATTR",
                                        &format!("unknown alu attribute '{key}'"),
                                        "use_rounding_or_overflow",
                                    ));
                                }
                            }
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.next();
                                if matches!(self.peek_kind(), TokenKind::RBracket) {
                                    return Err(self.err(
                                        "TRAILING_COMMA",
                                        "trailing comma forbidden in alu brackets",
                                        "remove_trailing_comma",
                                    ));
                                }
                            } else {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RBracket, "add_alu_rbracket")?;
                    }
                    return Ok(Expr::ScalarAlu {
                        op,
                        ty,
                        args,
                        overflow,
                        rounding,
                    });
                }
                if ident == "Array" && matches!(self.peek_ahead_kind(1), TokenKind::Lt) {
                    self.next(); // consume 'Array'
                    self.expect(&TokenKind::Lt, "add_array_lt")?;
                    let elem = self.parse_type(depth + 1)?;
                    self.expect(&TokenKind::Comma, "add_array_comma")?;
                    let len = self.expect_u32()?;
                    self.expect(&TokenKind::Gt, "add_array_gt")?;
                    self.expect(&TokenKind::LBracket, "add_array_lbracket")?;
                    let mut elems = Vec::new();
                    if !matches!(self.peek_kind(), TokenKind::RBracket) {
                        loop {
                            elems.push(self.parse_expr(depth + 1)?);
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.next();
                                if matches!(self.peek_kind(), TokenKind::RBracket) {
                                    return Err(self.err(
                                        "TRAILING_COMMA",
                                        "trailing comma forbidden in Array literal",
                                        "remove_trailing_comma",
                                    ));
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RBracket, "add_array_rbracket")?;
                    if elems.len() != len as usize {
                        return Err(self.err(
                            "ARRAY_LEN_MISMATCH",
                            &format!("declared length {len}, got {} elements", elems.len()),
                            "match_array_length",
                        ));
                    }
                    return Ok(Expr::ArrayLit { elem, len, elems });
                }

                // Typed scalar literal constructors like u8(72), u32(14), i32(-1), f32(0.0).
                if is_scalar_ctor(&ident) && matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
                    self.next(); // consume type name
                    self.next(); // consume '('
                    let lit = self.parse_scalar_lit(&ident)?;
                    self.expect(&TokenKind::RParen, "add_scalar_rparen")?;
                    return Ok(Expr::Lit(lit));
                }

                // Function / extern call: callee(args...)[:ret_type]
                if matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
                    self.next(); // consume callee ident
                    let args = self.parse_arg_list(depth + 1)?;
                    let ret_type = if matches!(self.peek_kind(), TokenKind::Colon) {
                        self.next();
                        Some(self.parse_type(depth + 1)?)
                    } else {
                        None
                    };
                    return Ok(Expr::Call {
                        callee: ident,
                        args,
                        ret_type,
                    });
                }

                // Variable reference
                self.next();
                Ok(Expr::Ref(ident))
            }
            other => Err(diag(
                "UNEXPECTED_EXPR",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                "fix_expression",
            )),
        }
    }

    fn parse_arg_list(&mut self, depth: usize) -> Result<Vec<Expr>, AionDiagnostic> {
        self.expect(&TokenKind::LParen, "add_arg_lparen")?;
        let mut args = Vec::new();
        if matches!(self.peek_kind(), TokenKind::RParen) {
            self.next();
            return Ok(args);
        }
        loop {
            args.push(self.parse_expr(depth)?);
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.next();
                if matches!(self.peek_kind(), TokenKind::RParen) {
                    return Err(self.err(
                        "TRAILING_COMMA",
                        "trailing comma forbidden in call argument list",
                        "remove_trailing_comma",
                    ));
                }
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "add_arg_rparen")?;
        Ok(args)
    }

    fn parse_scalar_lit(&mut self, ty: &str) -> Result<ScalarLit, AionDiagnostic> {
        let tok = self.next();
        match ty {
            "u8" => parse_uint(&tok, ty, &self.cur_node_id).and_then(|v| {
                u8::try_from(v)
                    .map(ScalarLit::U8)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "u16" => parse_uint(&tok, ty, &self.cur_node_id).and_then(|v| {
                u16::try_from(v)
                    .map(ScalarLit::U16)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "u32" => parse_uint(&tok, ty, &self.cur_node_id).and_then(|v| {
                u32::try_from(v)
                    .map(ScalarLit::U32)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "u64" => parse_uint(&tok, ty, &self.cur_node_id).map(ScalarLit::U64),
            "i8" => parse_int(&tok, ty, &self.cur_node_id).and_then(|v| {
                i8::try_from(v)
                    .map(ScalarLit::I8)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "i16" => parse_int(&tok, ty, &self.cur_node_id).and_then(|v| {
                i16::try_from(v)
                    .map(ScalarLit::I16)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "i32" => parse_int(&tok, ty, &self.cur_node_id).and_then(|v| {
                i32::try_from(v)
                    .map(ScalarLit::I32)
                    .map_err(|_| out_of_range(&tok, ty, &self.cur_node_id))
            }),
            "i64" => parse_int(&tok, ty, &self.cur_node_id).map(ScalarLit::I64),
            "f32" => parse_f32_bits(&tok, &self.cur_node_id).map(ScalarLit::F32Bits),
            "f64" => parse_f64_bits(&tok, &self.cur_node_id).map(ScalarLit::F64Bits),
            _ => Err(diag(
                "INVALID_SCALAR_TYPE",
                &self.cur_node_id,
                serde_json::json!({"offset": tok.pos, "type": ty}),
                "use_valid_scalar_type",
            )),
        }
    }
}

fn flush_block(pending_stmts_rev: &mut Vec<Expr>, tail: Option<Expr>) -> Expr {
    if pending_stmts_rev.is_empty() {
        return tail.unwrap_or(Expr::Unit);
    }
    let mut stmts = Vec::with_capacity(pending_stmts_rev.len());
    while let Some(s) = pending_stmts_rev.pop() {
        stmts.push(s);
    }
    if stmts.len() == 1 && tail.is_none() && matches!(&stmts[0], Expr::Return(_)) {
        return stmts.pop().unwrap();
    }
    Expr::Seq {
        stmts,
        tail: tail.map(Box::new),
    }
}

fn is_scalar_ctor(name: &str) -> bool {
    matches!(
        name,
        "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" | "f32" | "f64"
    )
}

fn out_of_range(tok: &Token, ty: &str, node_id: &str) -> AionDiagnostic {
    diag(
        "LITERAL_OUT_OF_RANGE",
        node_id,
        serde_json::json!({"offset": tok.pos, "type": ty}),
        "use_in_range_literal",
    )
}

fn parse_uint(tok: &Token, ty: &str, node_id: &str) -> Result<u64, AionDiagnostic> {
    match &tok.kind {
        TokenKind::IntLit(s) => {
            if let Some(hex) = s.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).map_err(|_| out_of_range(tok, ty, node_id))
            } else {
                s.parse::<u64>().map_err(|_| out_of_range(tok, ty, node_id))
            }
        }
        other => Err(diag(
            "EXPECTED_INTEGER",
            node_id,
            serde_json::json!({"offset": tok.pos, "type": ty, "got": format!("{other:?}")}),
            "insert_integer_literal",
        )),
    }
}

fn parse_int(tok: &Token, ty: &str, node_id: &str) -> Result<i64, AionDiagnostic> {
    match &tok.kind {
        TokenKind::IntLit(s) => {
            if let Some(hex) = s.strip_prefix("0x") {
                let u = u64::from_str_radix(hex, 16).map_err(|_| out_of_range(tok, ty, node_id))?;
                i64::try_from(u).map_err(|_| out_of_range(tok, ty, node_id))
            } else {
                s.parse::<i64>().map_err(|_| out_of_range(tok, ty, node_id))
            }
        }
        other => Err(diag(
            "EXPECTED_INTEGER",
            node_id,
            serde_json::json!({"offset": tok.pos, "type": ty, "got": format!("{other:?}")}),
            "insert_integer_literal",
        )),
    }
}

fn parse_f32_bits(tok: &Token, node_id: &str) -> Result<u32, AionDiagnostic> {
    match &tok.kind {
        TokenKind::FloatLit(s) => match s.as_str() {
            "-inf" => Ok(f32::NEG_INFINITY.to_bits()),
            _ => s
                .parse::<f32>()
                .map(f32::to_bits)
                .map_err(|_| out_of_range(tok, "f32", node_id)),
        },
        TokenKind::IntLit(s) => {
            if let Some(hex) = s.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).map_err(|_| out_of_range(tok, "f32", node_id))
            } else {
                s.parse::<f32>()
                    .map(f32::to_bits)
                    .map_err(|_| out_of_range(tok, "f32", node_id))
            }
        }
        TokenKind::Ident(s) => match s.as_str() {
            "nan" => Ok(f32::NAN.to_bits()),
            "inf" => Ok(f32::INFINITY.to_bits()),
            _ => Err(diag(
                "EXPECTED_FLOAT",
                node_id,
                serde_json::json!({"offset": tok.pos, "got": s}),
                "insert_f32_literal",
            )),
        },
        other => Err(diag(
            "EXPECTED_FLOAT",
            node_id,
            serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
            "insert_f32_literal",
        )),
    }
}

fn parse_f64_bits(tok: &Token, node_id: &str) -> Result<u64, AionDiagnostic> {
    match &tok.kind {
        TokenKind::FloatLit(s) => match s.as_str() {
            "-inf" => Ok(f64::NEG_INFINITY.to_bits()),
            _ => s
                .parse::<f64>()
                .map(f64::to_bits)
                .map_err(|_| out_of_range(tok, "f64", node_id)),
        },
        TokenKind::IntLit(s) => {
            if let Some(hex) = s.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).map_err(|_| out_of_range(tok, "f64", node_id))
            } else {
                s.parse::<f64>()
                    .map(f64::to_bits)
                    .map_err(|_| out_of_range(tok, "f64", node_id))
            }
        }
        TokenKind::Ident(s) => match s.as_str() {
            "nan" => Ok(f64::NAN.to_bits()),
            "inf" => Ok(f64::INFINITY.to_bits()),
            _ => Err(diag(
                "EXPECTED_FLOAT",
                node_id,
                serde_json::json!({"offset": tok.pos, "got": s}),
                "insert_f64_literal",
            )),
        },
        other => Err(diag(
            "EXPECTED_FLOAT",
            node_id,
            serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
            "insert_f64_literal",
        )),
    }
}

pub fn parse_aion_module(src: &str) -> Result<Vec<TopNode>, AionDiagnostic> {
    let tokens = lex(src)?;
    let mut parser = Parser::new(tokens);
    parser.parse_module()
}
