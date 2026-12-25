// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Zero-significant-whitespace lexer and recursive-descent parser for canonical `C1t_cc` `.aion`.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    AionDiagnostic, EnumDecl, EnumVariant, Expr, ExternCppNode, FnNode, MAX_AST_DEPTH,
    MAX_BYTE_LIT_LEN, MAX_DEPTH_CAP, MAX_ITERS_CAP, MAX_UNROLL_CAP, MatchArm, Param, Pattern,
    Provenance, ScalarLit, StructDecl, TopNode, Type,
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
    Dot,
    DotDot,
    Arrow,
    FatArrow,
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
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    tokens.push(Token { kind: TokenKind::FatArrow, pos: start });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Eq, pos: start });
                    i += 1;
                }
            }
            b'.' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                    tokens.push(Token { kind: TokenKind::DotDot, pos: start });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Dot, pos: start });
                    i += 1;
                }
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
    max_depth: Option<u32>,
    requires: Vec<Expr>,
    ensures: Vec<Expr>,
    scalar_oracle: Option<Expr>,
    exhaustive: Option<bool>,
}

enum BlockItem {
    Let {
        name: String,
        is_mut: bool,
        ty: Type,
        val: Expr,
    },
    SetMut {
        target: String,
        field: Option<String>,
        index: Option<Box<Expr>>,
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
                TokenKind::Ident(kw) if kw == "struct" => {
                    nodes.push(TopNode::Struct(self.parse_struct(attrs)?));
                }
                TokenKind::Ident(kw) if kw == "enum" => {
                    nodes.push(TopNode::Enum(self.parse_enum(attrs)?));
                }
                other => {
                    return Err(self.err(
                        "EXPECTED_TOP_DECL",
                        &format!("expected 'fn', 'extern', 'struct', or 'enum', got {other:?}"),
                        "add_top_level_decl",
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
            if name == "oracle" {
                if attrs.scalar_oracle.is_some() {
                    return Err(self.err("DUPLICATE_ATTR", "duplicate @oracle", "remove_duplicate_attr"));
                }
                self.expect(&TokenKind::LBrace, "add_oracle_lbrace")?;
                let expr = self.parse_expr(1)?;
                self.expect(&TokenKind::RBrace, "add_oracle_rbrace")?;
                attrs.scalar_oracle = Some(expr);
                continue;
            }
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
                "max_depth" => {
                    if attrs.max_depth.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @max_depth", "remove_duplicate_attr"));
                    }
                    let md = self.expect_u32()?;
                    if md == 0 || md > MAX_DEPTH_CAP {
                        return Err(self.err(
                            "MAX_DEPTH_EXCEEDED",
                            &format!("@max_depth({md}) must be in 1..={MAX_DEPTH_CAP}"),
                            "clamp_max_depth",
                        ));
                    }
                    attrs.max_depth = Some(md);
                }
                "requires" => {
                    attrs.requires.push(self.parse_expr(1)?);
                }
                "ensures" => {
                    attrs.ensures.push(self.parse_expr(1)?);
                }
                "exhaustive" => {
                    if attrs.exhaustive.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @exhaustive", "remove_duplicate_attr"));
                    }
                    attrs.exhaustive = Some(self.parse_bool_ident()?);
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
        if attrs.exhaustive.is_some() {
            return Err(self.err(
                "INVALID_ATTR",
                "@exhaustive is only valid on enum declarations",
                "remove_exhaustive_attr",
            ));
        }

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
            max_depth: attrs.max_depth,
            inputs,
            output,
            requires: attrs.requires,
            ensures: attrs.ensures,
            scalar_oracle: attrs.scalar_oracle,
            body,
        })
    }

    fn parse_struct(&mut self, attrs: NodeAttrs) -> Result<StructDecl, AionDiagnostic> {
        self.next(); // consume 'struct'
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
        // Non-callable type declarations default to @effects(pure) if omitted.
        let effects = attrs.effects.unwrap_or_else(|| vec!["pure".to_owned()]);
        if effects != ["pure"] {
            return Err(self.err(
                "INVALID_EFFECTS",
                "struct declaration must have @effects(pure)",
                "set_effects_pure",
            ));
        }
        if attrs.fp.is_some()
            || attrs.max_depth.is_some()
            || !attrs.requires.is_empty()
            || !attrs.ensures.is_empty()
            || attrs.scalar_oracle.is_some()
            || attrs.exhaustive.is_some()
        {
            return Err(self.err(
                "INVALID_ATTR",
                "invalid attribute on struct declaration",
                "remove_unsupported_attr",
            ));
        }

        let kw_align = self.expect_ident()?;
        if kw_align != "align" {
            return Err(self.err("EXPECTED_ALIGN", "expected 'align(N)'", "add_align_clause"));
        }
        self.expect(&TokenKind::LParen, "add_align_lparen")?;
        let align = self.expect_u32()?;
        self.expect(&TokenKind::RParen, "add_align_rparen")?;
        if !(1..=4096).contains(&align) || !align.is_power_of_two() {
            return Err(self.err(
                "INVALID_ALIGN",
                &format!("struct align({align}) must be a power of 2 in 1..=4096"),
                "use_power_of_two_align",
            ));
        }

        self.expect(&TokenKind::LBrace, "add_struct_lbrace")?;
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            let name = self.expect_ident()?;
            check_not_reserved(&name, &self.cur_node_id)?;
            if !seen.insert(name.clone()) {
                return Err(self.err(
                    "DUPLICATE_FIELD",
                    &format!("duplicate struct field '{name}'"),
                    "rename_duplicate_field",
                ));
            }
            self.expect(&TokenKind::Colon, "add_field_colon")?;
            let ty = self.parse_type(1)?;
            fields.push(Param { name, ty });
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "add_struct_rbrace")?;
        if fields.is_empty() {
            return Err(self.err(
                "EMPTY_STRUCT",
                "struct must declare at least one field",
                "add_struct_field",
            ));
        }

        Ok(StructDecl {
            lang_epoch,
            id,
            intent,
            provenance,
            effects,
            align,
            fields,
        })
    }

    fn parse_enum(&mut self, attrs: NodeAttrs) -> Result<EnumDecl, AionDiagnostic> {
        self.next(); // consume 'enum'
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
        // Non-callable type declarations default to @effects(pure) if omitted.
        let effects = attrs.effects.unwrap_or_else(|| vec!["pure".to_owned()]);
        if effects != ["pure"] {
            return Err(self.err(
                "INVALID_EFFECTS",
                "enum declaration must have @effects(pure)",
                "set_effects_pure",
            ));
        }
        if attrs.fp.is_some()
            || attrs.max_depth.is_some()
            || !attrs.requires.is_empty()
            || !attrs.ensures.is_empty()
            || attrs.scalar_oracle.is_some()
        {
            return Err(self.err(
                "INVALID_ATTR",
                "invalid attribute on enum declaration",
                "remove_unsupported_attr",
            ));
        }
        let exhaustive = attrs.exhaustive.unwrap_or(true);

        self.expect(&TokenKind::Colon, "add_enum_tag_colon")?;
        let tag_type = self.parse_type(1)?;
        if !is_int_type(&tag_type) {
            return Err(self.err(
                "INVALID_TAG_TYPE",
                "enum tag type must be an integer type",
                "use_int_tag_type",
            ));
        }

        self.expect(&TokenKind::LBrace, "add_enum_lbrace")?;
        let mut variants = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut seen_tags = BTreeSet::new();
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            let name = self.expect_ident()?;
            check_not_reserved(&name, &self.cur_node_id)?;
            if !seen_names.insert(name.clone()) {
                return Err(self.err(
                    "DUPLICATE_VARIANT",
                    &format!("duplicate enum variant '{name}'"),
                    "rename_duplicate_variant",
                ));
            }
            let payload = if matches!(self.peek_kind(), TokenKind::LParen) {
                self.next();
                let pt = self.parse_type(1)?;
                self.expect(&TokenKind::RParen, "add_variant_rparen")?;
                Some(pt)
            } else {
                None
            };
            self.expect(&TokenKind::Eq, "add_variant_tag_eq")?;
            let tag_tok = self.next();
            let tag = parse_int(&tag_tok, "i64", &self.cur_node_id)?;
            if !seen_tags.insert(tag) {
                return Err(self.err(
                    "DUPLICATE_TAG",
                    &format!("duplicate enum tag '{tag}'"),
                    "use_unique_tag",
                ));
            }
            variants.push(EnumVariant { name, tag, payload });
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "add_enum_rbrace")?;
        if variants.is_empty() {
            return Err(self.err(
                "EMPTY_ENUM",
                "enum must declare at least one variant",
                "add_enum_variant",
            ));
        }

        Ok(EnumDecl {
            lang_epoch,
            id,
            intent,
            provenance,
            effects,
            tag_type,
            exhaustive,
            variants,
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
        if attrs.max_depth.is_some()
            || !attrs.requires.is_empty()
            || !attrs.ensures.is_empty()
            || attrs.scalar_oracle.is_some()
            || attrs.exhaustive.is_some()
        {
            return Err(self.err(
                "INVALID_ATTR",
                "invalid attribute on extern declaration",
                "remove_unsupported_attr",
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
            "Vec" => {
                self.expect(&TokenKind::Lt, "add_vec_lt")?;
                let elem = self.parse_type(depth + 1)?;
                if !is_scalar_type(&elem) {
                    return Err(self.err(
                        "INVALID_VEC_ELEM",
                        "Vec element type must be a scalar type",
                        "use_scalar_vec_elem",
                    ));
                }
                self.expect(&TokenKind::Comma, "add_vec_comma")?;
                let lanes = self.expect_u32()?;
                if !is_valid_simd_lanes(lanes) {
                    return Err(self.err(
                        "INVALID_VEC_LANES",
                        &format!("Vec lane count {lanes} must be one of 1,2,4,8,16,32,64"),
                        "use_power_of_two_lanes_1_to_64",
                    ));
                }
                self.expect(&TokenKind::Gt, "add_vec_gt")?;
                Ok(Type::Vec {
                    elem: Box::new(elem),
                    lanes,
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
                TokenKind::Ident(kw) if kw == "set" => {
                    self.next(); // consume 'set'
                    let raw = self.expect_ident()?;
                    let (target, mut field) = if let Some((t, f)) = raw.split_once('.') {
                        (t.to_string(), Some(f.to_string()))
                    } else {
                        (raw, None)
                    };
                    if field.is_none() && matches!(self.peek_kind(), TokenKind::Dot) {
                        self.next();
                        field = Some(self.expect_ident()?);
                    }
                    let index = if matches!(self.peek_kind(), TokenKind::LBracket) {
                        self.next();
                        let idx = self.parse_expr(depth + 1)?;
                        self.expect(&TokenKind::RBracket, "add_set_index_rbracket")?;
                        Some(Box::new(idx))
                    } else {
                        None
                    };
                    self.expect(&TokenKind::Eq, "add_set_eq")?;
                    let val = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::Semi, "add_set_semicolon")?;
                    items.push(BlockItem::SetMut {
                        target,
                        field,
                        index,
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
                    } else if matches!(
                        expr,
                        Expr::If { .. }
                            | Expr::Match { .. }
                            | Expr::ForRange { .. }
                            | Expr::While { .. }
                    ) {
                        // Allow brace-delimited control-flow statements without mandatory trailing `;`.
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

        // Fold items right-to-left into nested Let / SetMut / Seq / tail without stack growth on flat blocks.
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
                BlockItem::SetMut {
                    target,
                    field,
                    index,
                    val,
                } => {
                    let body = flush_block(&mut pending_stmts, acc.take());
                    acc = Some(Expr::SetMut {
                        target,
                        field,
                        index,
                        val: Box::new(val),
                        body: Box::new(body),
                    });
                }
            }
        }

        Ok(flush_block(&mut pending_stmts, acc))
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.parse_expr_inner(depth, true)
    }

    fn parse_expr_no_struct(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.parse_expr_inner(depth, false)
    }

    fn parse_expr_inner(
        &mut self,
        depth: usize,
        allow_struct_lit: bool,
    ) -> Result<Expr, AionDiagnostic> {
        self.check_depth(depth)?;
        let tok = self.peek().clone();
        let mut expr = match tok.kind {
            TokenKind::ByteLit(bytes) => {
                self.next();
                Expr::ByteLit(bytes)
            }
            TokenKind::LBrace => {
                self.next();
                let expr = self.parse_block_contents(depth + 1)?;
                self.expect(&TokenKind::RBrace, "add_rbrace")?;
                expr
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
                let inner = self.parse_expr_inner(paren_depth, true)?;
                for _ in 0..rparen_count {
                    self.expect(&TokenKind::RParen, "add_rparen")?;
                }
                inner
            }
            TokenKind::At => {
                self.parse_while(depth)?
            }
            TokenKind::Ident(ident) => {
                if ident == "unit" {
                    self.next();
                    Expr::Unit
                } else if ident == "true" {
                    self.next();
                    Expr::Lit(ScalarLit::Bool(true))
                } else if ident == "false" {
                    self.next();
                    Expr::Lit(ScalarLit::Bool(false))
                } else if ident == "break" {
                    self.next();
                    Expr::Break
                } else if ident == "continue" {
                    self.next();
                    Expr::Continue
                } else if ident == "assert" && matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
                    self.next(); // consume 'assert'
                    self.next(); // consume '('
                    let cond = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::RParen, "add_assert_rparen")?;
                    Expr::Assert(Box::new(cond))
                } else if ident == "unreachable"
                    && matches!(self.peek_ahead_kind(1), TokenKind::LParen)
                {
                    self.next(); // consume 'unreachable'
                    self.next(); // consume '('
                    self.expect(&TokenKind::RParen, "add_unreachable_rparen")?;
                    Expr::Unreachable
                } else if ident == "return" {
                    self.next();
                    let val = self.parse_expr(depth + 1)?;
                    return Ok(Expr::Return(Box::new(val)));
                } else if ident == "while" {
                    return Err(self.err(
                        "MISSING_MAX_ITERS",
                        "while loop requires @max_iters(1..=65536) and @decreases(...)",
                        "add_max_iters_attr",
                    ));
                } else if ident == "for" {
                    self.parse_for(depth)?
                } else if ident == "match" {
                    self.parse_match(depth)?
                } else if ident == "if" {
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
                    Expr::If {
                        cond: Box::new(cond),
                        then_branch: Box::new(then_branch),
                        else_branch,
                    }
                } else if ident == "slice" && matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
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
                    Expr::SliceView {
                        base: Box::new(base),
                        offset: Box::new(offset),
                        len: Box::new(len),
                        is_mut,
                        elem_type,
                    }
                } else if ident == "alu" && matches!(self.peek_ahead_kind(1), TokenKind::ColonColon)
                {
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
                    Expr::ScalarAlu {
                        op,
                        ty,
                        args,
                        overflow,
                        rounding,
                    }
                } else if ident == "simd" && matches!(self.peek_ahead_kind(1), TokenKind::ColonColon)
                {
                    self.next(); // consume 'simd'
                    self.next(); // consume '::'
                    let op = self.expect_ident()?;
                    let expected_arity = simd_op_arity(&op).ok_or_else(|| {
                        self.err(
                            "UNKNOWN_SIMD_OP",
                            &format!("unknown simd op '{op}'"),
                            "use_supported_simd_op",
                        )
                    })?;
                    self.expect(&TokenKind::Lt, "add_simd_lt")?;
                    let elem_type = self.parse_type(depth + 1)?;
                    if !is_scalar_type(&elem_type) {
                        return Err(self.err(
                            "INVALID_VEC_ELEM",
                            "simd element type must be a scalar type",
                            "use_scalar_vec_elem",
                        ));
                    }
                    self.expect(&TokenKind::Comma, "add_simd_comma")?;
                    let lanes = self.expect_u32()?;
                    if !is_valid_simd_lanes(lanes) {
                        return Err(self.err(
                            "INVALID_VEC_LANES",
                            &format!("simd lane count {lanes} must be one of 1,2,4,8,16,32,64"),
                            "use_power_of_two_lanes_1_to_64",
                        ));
                    }
                    self.expect(&TokenKind::Gt, "add_simd_gt")?;
                    let args = self.parse_arg_list(depth + 1)?;
                    if args.len() != expected_arity {
                        return Err(self.err(
                            "SIMD_ARITY_MISMATCH",
                            &format!(
                                "simd::{op} expects {expected_arity} args, got {}",
                                args.len()
                            ),
                            "fix_simd_arg_count",
                        ));
                    }
                    let mut overflow = None;
                    let mut rounding = None;
                    if matches!(self.peek_kind(), TokenKind::LBracket) {
                        self.next();
                        if matches!(self.peek_kind(), TokenKind::RBracket) {
                            return Err(self.err(
                                "EMPTY_SIMD_ATTRS",
                                "empty '[]' on simd op",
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
                                        "UNKNOWN_SIMD_ATTR",
                                        &format!("unknown simd attribute '{key}'"),
                                        "use_rounding_or_overflow",
                                    ));
                                }
                            }
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.next();
                                if matches!(self.peek_kind(), TokenKind::RBracket) {
                                    return Err(self.err(
                                        "TRAILING_COMMA",
                                        "trailing comma forbidden in simd brackets",
                                        "remove_trailing_comma",
                                    ));
                                }
                            } else {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RBracket, "add_simd_rbracket")?;
                    }
                    Expr::SimdLaneOp {
                        op,
                        elem_type,
                        lanes,
                        args,
                        rounding,
                        overflow,
                    }
                } else if ident == "Array" && matches!(self.peek_ahead_kind(1), TokenKind::Lt) {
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
                    Expr::ArrayLit { elem, len, elems }
                } else if is_scalar_ctor(&ident)
                    && matches!(self.peek_ahead_kind(1), TokenKind::LParen)
                {
                    // Typed scalar literal constructors like u8(72), u32(14), i32(-1), f32(0.0).
                    self.next(); // consume type name
                    self.next(); // consume '('
                    let lit = self.parse_scalar_lit(&ident)?;
                    self.expect(&TokenKind::RParen, "add_scalar_rparen")?;
                    Expr::Lit(lit)
                } else if matches!(self.peek_ahead_kind(1), TokenKind::ColonColon) {
                    // Enum literal: EnumId::Variant[(payload)]
                    self.next(); // consume enum_id
                    self.next(); // consume '::'
                    let variant = self.expect_ident()?;
                    let payload = if matches!(self.peek_kind(), TokenKind::LParen) {
                        self.next();
                        let inner = self.parse_expr(depth + 1)?;
                        self.expect(&TokenKind::RParen, "add_enum_payload_rparen")?;
                        Some(Box::new(inner))
                    } else {
                        None
                    };
                    Expr::EnumLit {
                        enum_id: ident,
                        variant,
                        payload,
                    }
                } else if allow_struct_lit
                    && matches!(self.peek_ahead_kind(1), TokenKind::LBrace)
                {
                    // Struct literal: StructId{field:expr,...}
                    self.next(); // consume struct_id
                    self.next(); // consume '{'
                    let mut fields = Vec::new();
                    while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                        let fname = self.expect_ident()?;
                        self.expect(&TokenKind::Colon, "add_struct_field_colon")?;
                        let fval = self.parse_expr(depth + 1)?;
                        fields.push((fname, fval));
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RBrace, "add_struct_lit_rbrace")?;
                    Expr::StructLit {
                        struct_id: ident,
                        fields,
                    }
                } else if matches!(self.peek_ahead_kind(1), TokenKind::LParen) {
                    // Function / extern call: callee(args...)[:ret_type]
                    self.next(); // consume callee ident
                    let args = self.parse_arg_list(depth + 1)?;
                    let ret_type = if matches!(self.peek_kind(), TokenKind::Colon) {
                        self.next();
                        Some(self.parse_type(depth + 1)?)
                    } else {
                        None
                    };
                    Expr::Call {
                        callee: ident,
                        args,
                        ret_type,
                    }
                } else {
                    // Variable reference or dotted field chain (e.g., p.x, s.len, a.b.c).
                    self.next();
                    let mut parts = ident.split('.');
                    let first = parts.next().unwrap_or(&ident).to_string();
                    let mut acc = Expr::Ref(first);
                    for part in parts {
                        acc = Expr::Field {
                            base: Box::new(acc),
                            name: part.to_string(),
                        };
                    }
                    acc
                }
            }
            other => {
                return Err(diag(
                    "UNEXPECTED_EXPR",
                    &self.cur_node_id,
                    serde_json::json!({"offset": tok.pos, "got": format!("{other:?}")}),
                    "fix_expression",
                ));
            }
        };

        // Postfix field access (.ident) and typed slice/array indexing ([idx]:T).
        loop {
            match self.peek_kind() {
                TokenKind::Dot => {
                    self.next();
                    let name = self.expect_ident()?;
                    expr = Expr::Field {
                        base: Box::new(expr),
                        name,
                    };
                }
                TokenKind::LBracket => {
                    self.next();
                    let index = self.parse_expr(depth + 1)?;
                    self.expect(&TokenKind::RBracket, "add_index_rbracket")?;
                    self.expect(&TokenKind::Colon, "add_index_elem_type_colon")?;
                    let elem_type = self.parse_type(depth + 1)?;
                    expr = Expr::IndexGet {
                        base: Box::new(expr),
                        index: Box::new(index),
                        elem_type,
                    };
                }
                _ => break,
            }
        }

        Ok(expr)
    }

    fn parse_for(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.next(); // consume 'for'
        let var = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "add_for_var_colon")?;
        let ty = self.parse_type(depth + 1)?;
        let kw_in = self.expect_ident()?;
        if kw_in != "in" {
            return Err(self.err("EXPECTED_IN", "expected 'in' in for loop", "add_in_kw"));
        }
        let start = self.parse_expr_no_struct(depth + 1)?;
        self.expect(&TokenKind::DotDot, "add_for_dotdot")?;
        let end = self.parse_expr_no_struct(depth + 1)?;
        let step = if matches!(self.peek_kind(), TokenKind::Ident(k) if k == "step") {
            self.next();
            let st = self.parse_expr_no_struct(depth + 1)?;
            if contains_overflow_wrap(&st) {
                return Err(self.err(
                    "FOR_STEP_OVERFLOW_WRAP",
                    "for-loop step forbids overflow=wrap",
                    "use_overflow_trap",
                ));
            }
            Some(Box::new(st))
        } else {
            None
        };
        let mut unroll = None;
        let mut invariant = None;
        let mut decreases = None;
        while matches!(self.peek_kind(), TokenKind::At) {
            self.next();
            let attr = self.expect_ident()?;
            self.expect(&TokenKind::LParen, "add_for_attr_lparen")?;
            match attr.as_str() {
                "unroll" => {
                    if unroll.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @unroll", "remove_duplicate_attr"));
                    }
                    let u = self.expect_u32()?;
                    if u == 0 || u > MAX_UNROLL_CAP {
                        return Err(self.err(
                            "MAX_UNROLL_CAP_EXCEEDED",
                            &format!("@unroll({u}) must be in 1..={MAX_UNROLL_CAP}"),
                            "clamp_unroll_factor",
                        ));
                    }
                    unroll = Some(u);
                }
                "invariant" => {
                    if invariant.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @invariant", "remove_duplicate_attr"));
                    }
                    invariant = Some(Box::new(self.parse_expr(depth + 1)?));
                }
                "decreases" => {
                    if decreases.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @decreases", "remove_duplicate_attr"));
                    }
                    decreases = Some(Box::new(self.parse_expr(depth + 1)?));
                }
                other => {
                    return Err(self.err(
                        "UNKNOWN_FOR_ATTR",
                        &format!("unknown for-loop attribute '@{other}'"),
                        "remove_unknown_attr",
                    ));
                }
            }
            self.expect(&TokenKind::RParen, "add_for_attr_rparen")?;
        }
        self.expect(&TokenKind::LBrace, "add_for_lbrace")?;
        let body = self.parse_block_contents(depth + 1)?;
        self.expect(&TokenKind::RBrace, "add_for_rbrace")?;
        Ok(Expr::ForRange {
            var,
            ty,
            start: Box::new(start),
            end: Box::new(end),
            step,
            unroll,
            invariant,
            decreases,
            body: Box::new(body),
        })
    }

    fn parse_while(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        let mut max_iters = None;
        let mut invariant = None;
        let mut decreases = None;
        while matches!(self.peek_kind(), TokenKind::At) {
            self.next();
            let attr = self.expect_ident()?;
            self.expect(&TokenKind::LParen, "add_while_attr_lparen")?;
            match attr.as_str() {
                "max_iters" => {
                    if max_iters.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @max_iters", "remove_duplicate_attr"));
                    }
                    let n = self.expect_u32()?;
                    if n == 0 || n > MAX_ITERS_CAP {
                        return Err(self.err(
                            "MAX_ITERS_CAP_EXCEEDED",
                            &format!("@max_iters({n}) must be in 1..={MAX_ITERS_CAP}"),
                            "clamp_max_iters",
                        ));
                    }
                    max_iters = Some(n);
                }
                "invariant" => {
                    if invariant.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @invariant", "remove_duplicate_attr"));
                    }
                    invariant = Some(Box::new(self.parse_expr(depth + 1)?));
                }
                "decreases" => {
                    if decreases.is_some() {
                        return Err(self.err("DUPLICATE_ATTR", "duplicate @decreases", "remove_duplicate_attr"));
                    }
                    decreases = Some(Box::new(self.parse_expr(depth + 1)?));
                }
                other => {
                    return Err(self.err(
                        "UNKNOWN_WHILE_ATTR",
                        &format!("unknown while-loop attribute '@{other}'"),
                        "remove_unknown_attr",
                    ));
                }
            }
            self.expect(&TokenKind::RParen, "add_while_attr_rparen")?;
        }
        let kw = self.expect_ident()?;
        if kw != "while" {
            return Err(self.err(
                "EXPECTED_WHILE",
                "expected 'while' after loop attributes",
                "add_while_kw",
            ));
        }
        let max_iters = max_iters.ok_or_else(|| {
            self.err(
                "MISSING_MAX_ITERS",
                "while loop requires @max_iters(1..=65536)",
                "add_max_iters_attr",
            )
        })?;
        let decreases = decreases.ok_or_else(|| {
            self.err(
                "MISSING_DECREASES",
                "while loop requires @decreases(expr)",
                "add_decreases_attr",
            )
        })?;
        self.expect(&TokenKind::LParen, "add_while_lparen")?;
        let cond = self.parse_expr(depth + 1)?;
        self.expect(&TokenKind::RParen, "add_while_rparen")?;
        self.expect(&TokenKind::LBrace, "add_while_lbrace")?;
        let body = self.parse_block_contents(depth + 1)?;
        self.expect(&TokenKind::RBrace, "add_while_rbrace")?;
        Ok(Expr::While {
            max_iters,
            invariant,
            decreases,
            cond: Box::new(cond),
            body: Box::new(body),
        })
    }

    fn parse_match(&mut self, depth: usize) -> Result<Expr, AionDiagnostic> {
        self.next(); // consume 'match'
        self.expect(&TokenKind::LParen, "add_match_lparen")?;
        let scrutinee = self.parse_expr(depth + 1)?;
        self.expect(&TokenKind::RParen, "add_match_rparen")?;
        self.expect(&TokenKind::LBrace, "add_match_lbrace")?;
        let mut arms = Vec::new();
        while !matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
            let pat = self.parse_pattern(depth + 1)?;
            self.expect(&TokenKind::FatArrow, "add_match_fat_arrow")?;
            let body = self.parse_expr(depth + 1)?;
            arms.push(MatchArm { pat, body });
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "add_match_rbrace")?;
        Ok(Expr::Match {
            scrutinee: Box::new(scrutinee),
            arms,
        })
    }

    fn parse_pattern(&mut self, depth: usize) -> Result<Pattern, AionDiagnostic> {
        self.check_depth(depth)?;
        let ident = self.expect_ident()?;
        if ident == "_" {
            return Ok(Pattern::Wild);
        }
        if ident == "true" {
            return Ok(Pattern::Lit(ScalarLit::Bool(true)));
        }
        if ident == "false" {
            return Ok(Pattern::Lit(ScalarLit::Bool(false)));
        }
        if is_scalar_ctor(&ident) && matches!(self.peek_kind(), TokenKind::LParen) {
            self.next();
            let lit = self.parse_scalar_lit(&ident)?;
            self.expect(&TokenKind::RParen, "add_pat_scalar_rparen")?;
            return Ok(Pattern::Lit(lit));
        }
        if matches!(self.peek_kind(), TokenKind::ColonColon) {
            self.next(); // consume '::'
            let variant = self.expect_ident()?;
            let payload = if matches!(self.peek_kind(), TokenKind::LParen) {
                self.next();
                let inner = self.parse_pattern(depth + 1)?;
                self.expect(&TokenKind::RParen, "add_pat_payload_rparen")?;
                Some(Box::new(inner))
            } else {
                None
            };
            return Ok(Pattern::Enum {
                enum_id: ident,
                variant,
                payload,
            });
        }
        Ok(Pattern::Bind(ident))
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
    if stmts.len() == 1
        && tail.is_none()
        && matches!(
            &stmts[0],
            Expr::Return(_) | Expr::Break | Expr::Continue | Expr::Assert(_) | Expr::Unreachable
        )
    {
        return stmts.pop().unwrap();
    }
    Expr::Seq {
        stmts,
        tail: tail.map(Box::new),
    }
}

fn is_int_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::U8 | Type::U16 | Type::U32 | Type::U64 | Type::I8 | Type::I16 | Type::I32 | Type::I64
    )
}

fn is_scalar_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::U8
            | Type::U16
            | Type::U32
            | Type::U64
            | Type::I8
            | Type::I16
            | Type::I32
            | Type::I64
            | Type::F16
            | Type::Bf16
            | Type::F32
            | Type::F64
            | Type::Bool
    )
}

fn is_valid_simd_lanes(lanes: u32) -> bool {
    matches!(lanes, 1 | 2 | 4 | 8 | 16 | 32 | 64)
}

fn simd_op_arity(op: &str) -> Option<usize> {
    match op {
        "vsplat" | "vabs" | "vsqrt" | "vreduce_add" | "vreduce_max" | "vreduce_min" => Some(1),
        "vload" | "vadd" | "vsub" | "vmul" | "vmin" | "vmax" => Some(2),
        "vfma" | "vstore" => Some(3),
        _ => None,
    }
}

fn extract_slice_root(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Ref(name) => Some(name.as_str()),
        Expr::SliceView { base, .. } => extract_slice_root(base),
        _ => None,
    }
}

fn check_not_reserved(name: &str, node_id: &str) -> Result<(), AionDiagnostic> {
    if name.starts_with("__") {
        Err(diag(
            "RESERVED_KEYWORD_BINDING",
            node_id,
            serde_json::json!({"name": name}),
            "rename_binding_without_double_underscore",
        ))
    } else {
        Ok(())
    }
}

fn contains_overflow_wrap(expr: &Expr) -> bool {
    match expr {
        Expr::ScalarAlu { overflow, args, .. } | Expr::SimdLaneOp { overflow, args, .. } => {
            if overflow.as_deref() == Some("wrap") {
                return true;
            }
            args.iter().any(contains_overflow_wrap)
        }
        Expr::ArrayLit { elems, .. } => elems.iter().any(contains_overflow_wrap),
        Expr::Call { args, .. } => args.iter().any(contains_overflow_wrap),
        Expr::SliceView {
            base, offset, len, ..
        } => {
            contains_overflow_wrap(base)
                || contains_overflow_wrap(offset)
                || contains_overflow_wrap(len)
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            contains_overflow_wrap(cond)
                || contains_overflow_wrap(then_branch)
                || else_branch
                    .as_deref()
                    .is_some_and(contains_overflow_wrap)
        }
        Expr::Let { val, body, .. } => contains_overflow_wrap(val) || contains_overflow_wrap(body),
        Expr::Return(v) | Expr::Assert(v) => contains_overflow_wrap(v),
        Expr::Seq { stmts, tail } => {
            stmts.iter().any(contains_overflow_wrap)
                || tail.as_deref().is_some_and(contains_overflow_wrap)
        }
        Expr::StructLit { fields, .. } => fields.iter().any(|(_, v)| contains_overflow_wrap(v)),
        Expr::Field { base, .. } => contains_overflow_wrap(base),
        Expr::EnumLit { payload, .. } => {
            payload.as_deref().is_some_and(contains_overflow_wrap)
        }
        Expr::Match { scrutinee, arms } => {
            contains_overflow_wrap(scrutinee)
                || arms.iter().any(|a| contains_overflow_wrap(&a.body))
        }
        Expr::IndexGet { base, index, .. } => {
            contains_overflow_wrap(base) || contains_overflow_wrap(index)
        }
        Expr::SetMut {
            index, val, body, ..
        } => {
            index.as_deref().is_some_and(contains_overflow_wrap)
                || contains_overflow_wrap(val)
                || contains_overflow_wrap(body)
        }
        Expr::ForRange {
            start,
            end,
            step,
            invariant,
            decreases,
            body,
            ..
        } => {
            contains_overflow_wrap(start)
                || contains_overflow_wrap(end)
                || step.as_deref().is_some_and(contains_overflow_wrap)
                || invariant.as_deref().is_some_and(contains_overflow_wrap)
                || decreases.as_deref().is_some_and(contains_overflow_wrap)
                || contains_overflow_wrap(body)
        }
        Expr::While {
            invariant,
            decreases,
            cond,
            body,
            ..
        } => {
            invariant.as_deref().is_some_and(contains_overflow_wrap)
                || contains_overflow_wrap(decreases)
                || contains_overflow_wrap(cond)
                || contains_overflow_wrap(body)
        }
        Expr::Unit
        | Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Unreachable => false,
    }
}

fn validate_module(nodes: &[TopNode]) -> Result<(), AionDiagnostic> {
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut enums: BTreeMap<&str, &EnumDecl> = BTreeMap::new();
    for node in nodes {
        if !seen_ids.insert(node.id()) {
            return Err(AionDiagnostic {
                error_code: "DUPLICATE_NODE_ID".to_owned(),
                node_id: node.id().to_owned(),
                violated_clause_idx: 0,
                minimal_counterexample_inputs: serde_json::Value::Null,
                suggested_ast_repair_op: "deduplicate_top_node_id".to_owned(),
            });
        }
        if let TopNode::Enum(e) = node {
            enums.insert(e.id.as_str(), e);
        }
    }

    for node in nodes {
        match node {
            TopNode::ExternCpp(e) => {
                for p in &e.inputs {
                    check_not_reserved(&p.name, &e.id)?;
                }
                check_not_reserved(&e.output.name, &e.id)?;
            }
            TopNode::Struct(s) => {
                for f in &s.fields {
                    check_not_reserved(&f.name, &s.id)?;
                }
            }
            TopNode::Enum(e) => {
                for v in &e.variants {
                    check_not_reserved(&v.name, &e.id)?;
                }
            }
            TopNode::Fn(f) => validate_fn(f, &enums)?,
        }
    }
    Ok(())
}

struct FnValidator<'a> {
    node_id: &'a str,
    has_mem_arg_mut: bool,
    param_names: BTreeSet<String>,
    slice_from_param: BTreeSet<String>,
    scope: BTreeSet<String>,
    enums: &'a BTreeMap<&'a str, &'a EnumDecl>,
}

fn validate_fn(f: &FnNode, enums: &BTreeMap<&str, &EnumDecl>) -> Result<(), AionDiagnostic> {
    let mut param_names = BTreeSet::new();
    let mut scope = BTreeSet::new();
    for p in &f.inputs {
        check_not_reserved(&p.name, &f.id)?;
        if !scope.insert(p.name.clone()) {
            return Err(diag(
                "SHADOWED_BINDING",
                &f.id,
                serde_json::json!({"name": p.name}),
                "rename_duplicate_param",
            ));
        }
        param_names.insert(p.name.clone());
    }
    check_not_reserved(&f.output.name, &f.id)?;

    let mut v = FnValidator {
        node_id: &f.id,
        has_mem_arg_mut: f.effects.iter().any(|e| e == "mem.arg_mut"),
        param_names,
        slice_from_param: BTreeSet::new(),
        scope,
        enums,
    };

    for req in &f.requires {
        v.check_expr(req, false)?;
    }
    for ens in &f.ensures {
        v.check_expr(ens, false)?;
    }
    if let Some(oracle) = &f.scalar_oracle {
        v.check_expr(oracle, false)?;
    }
    v.check_expr(&f.body, false)?;

    if f.output.ty != Type::Unit && !definitely_returns(&f.body) {
        return Err(diag(
            "UNINITIALIZED_RETURN",
            &f.id,
            serde_json::json!({"output": f.output.name}),
            "add_return_on_all_paths",
        ));
    }
    Ok(())
}

impl<'a> FnValidator<'a> {
    fn check_expr(&mut self, expr: &Expr, in_loop: bool) -> Result<(), AionDiagnostic> {
        match expr {
            Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) | Expr::Unreachable => {
                Ok(())
            }
            Expr::Break => {
                if !in_loop {
                    Err(diag(
                        "BREAK_OUTSIDE_LOOP",
                        self.node_id,
                        serde_json::json!({}),
                        "move_break_inside_loop",
                    ))
                } else {
                    Ok(())
                }
            }
            Expr::Continue => {
                if !in_loop {
                    Err(diag(
                        "CONTINUE_OUTSIDE_LOOP",
                        self.node_id,
                        serde_json::json!({}),
                        "move_continue_inside_loop",
                    ))
                } else {
                    Ok(())
                }
            }
            Expr::ArrayLit { elems, .. } => {
                for e in elems {
                    self.check_expr(e, in_loop)?;
                }
                Ok(())
            }
            Expr::Call { args, .. } | Expr::ScalarAlu { args, .. } => {
                for a in args {
                    self.check_expr(a, in_loop)?;
                }
                Ok(())
            }
            Expr::SimdLaneOp { op, args, .. } => {
                if op == "vstore" && !self.has_mem_arg_mut {
                    if let Some(target) = args.first().and_then(extract_slice_root) {
                        if self.param_names.contains(target)
                            || self.slice_from_param.contains(target)
                        {
                            return Err(diag(
                                "MEM_ARG_MUT_MISSING",
                                self.node_id,
                                serde_json::json!({"target": target}),
                                "add_effects(mem.arg_mut)",
                            ));
                        }
                    }
                }
                for a in args {
                    self.check_expr(a, in_loop)?;
                }
                Ok(())
            }
            Expr::SliceView {
                base, offset, len, ..
            } => {
                self.check_expr(base, in_loop)?;
                self.check_expr(offset, in_loop)?;
                self.check_expr(len, in_loop)
            }
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.check_expr(cond, in_loop)?;
                self.check_expr(then_branch, in_loop)?;
                if let Some(eb) = else_branch {
                    self.check_expr(eb, in_loop)?;
                }
                Ok(())
            }
            Expr::Let {
                name, val, body, ..
            } => {
                check_not_reserved(name, self.node_id)?;
                self.check_expr(val, in_loop)?;
                if self.scope.contains(name) {
                    return Err(diag(
                        "SHADOWED_BINDING",
                        self.node_id,
                        serde_json::json!({"name": name}),
                        "rename_shadowed_binding",
                    ));
                }
                let derived_slice = match val.as_ref() {
                    Expr::SliceView { base, .. } => extract_slice_root(base).is_some_and(|b| {
                        self.param_names.contains(b) || self.slice_from_param.contains(b)
                    }),
                    _ => false,
                };
                self.scope.insert(name.clone());
                if derived_slice {
                    self.slice_from_param.insert(name.clone());
                }
                let res = self.check_expr(body, in_loop);
                self.scope.remove(name);
                if derived_slice {
                    self.slice_from_param.remove(name);
                }
                res
            }
            Expr::SetMut {
                target,
                index,
                val,
                body,
                ..
            } => {
                if !self.has_mem_arg_mut
                    && (self.param_names.contains(target) || self.slice_from_param.contains(target))
                {
                    return Err(diag(
                        "MEM_ARG_MUT_MISSING",
                        self.node_id,
                        serde_json::json!({"target": target}),
                        "add_effects(mem.arg_mut)",
                    ));
                }
                if let Some(idx) = index {
                    self.check_expr(idx, in_loop)?;
                }
                self.check_expr(val, in_loop)?;
                self.check_expr(body, in_loop)
            }
            Expr::Return(v) | Expr::Assert(v) => self.check_expr(v, in_loop),
            Expr::Seq { stmts, tail } => {
                for s in stmts {
                    self.check_expr(s, in_loop)?;
                }
                if let Some(t) = tail {
                    self.check_expr(t, in_loop)?;
                }
                Ok(())
            }
            Expr::StructLit { fields, .. } => {
                for (_, v) in fields {
                    self.check_expr(v, in_loop)?;
                }
                Ok(())
            }
            Expr::Field { base, .. } => self.check_expr(base, in_loop),
            Expr::EnumLit { payload, .. } => {
                if let Some(p) = payload {
                    self.check_expr(p, in_loop)?;
                }
                Ok(())
            }
            Expr::IndexGet { base, index, .. } => {
                self.check_expr(base, in_loop)?;
                self.check_expr(index, in_loop)
            }
            Expr::ForRange {
                var,
                start,
                end,
                step,
                invariant,
                decreases,
                body,
                ..
            } => {
                check_not_reserved(var, self.node_id)?;
                self.check_expr(start, in_loop)?;
                self.check_expr(end, in_loop)?;
                if let Some(st) = step {
                    if contains_overflow_wrap(st) {
                        return Err(diag(
                            "FOR_STEP_OVERFLOW_WRAP",
                            self.node_id,
                            serde_json::json!({"var": var}),
                            "use_overflow_trap",
                        ));
                    }
                    self.check_expr(st, in_loop)?;
                }
                if self.scope.contains(var) {
                    return Err(diag(
                        "SHADOWED_BINDING",
                        self.node_id,
                        serde_json::json!({"name": var}),
                        "rename_loop_var",
                    ));
                }
                self.scope.insert(var.clone());
                let res = (|| {
                    if let Some(inv) = invariant {
                        self.check_expr(inv, in_loop)?;
                    }
                    if let Some(dec) = decreases {
                        self.check_expr(dec, in_loop)?;
                    }
                    self.check_expr(body, true)
                })();
                self.scope.remove(var);
                res
            }
            Expr::While {
                invariant,
                decreases,
                cond,
                body,
                ..
            } => {
                if let Some(inv) = invariant {
                    self.check_expr(inv, in_loop)?;
                }
                self.check_expr(decreases, in_loop)?;
                self.check_expr(cond, in_loop)?;
                self.check_expr(body, true)
            }
            Expr::Match { scrutinee, arms } => {
                self.check_expr(scrutinee, in_loop)?;
                self.check_match_exhaustiveness(arms)?;
                for arm in arms {
                    let mut bound = Vec::new();
                    self.collect_pattern_bindings(&arm.pat, &mut bound)?;
                    for b in &bound {
                        self.scope.insert(b.clone());
                    }
                    let res = self.check_expr(&arm.body, in_loop);
                    for b in &bound {
                        self.scope.remove(b);
                    }
                    res?;
                }
                Ok(())
            }
        }
    }

    fn collect_pattern_bindings(
        &self,
        pat: &Pattern,
        out: &mut Vec<String>,
    ) -> Result<(), AionDiagnostic> {
        match pat {
            Pattern::Wild | Pattern::Lit(_) => Ok(()),
            Pattern::Bind(name) => {
                check_not_reserved(name, self.node_id)?;
                if self.scope.contains(name) || out.iter().any(|existing| existing == name) {
                    return Err(diag(
                        "SHADOWED_BINDING",
                        self.node_id,
                        serde_json::json!({"name": name}),
                        "rename_pattern_binding",
                    ));
                }
                out.push(name.clone());
                Ok(())
            }
            Pattern::Enum {
                enum_id,
                variant,
                payload,
            } => {
                if let Some(enum_decl) = self.enums.get(enum_id.as_str()) {
                    if !enum_decl.variants.iter().any(|v| v.name == *variant) {
                        return Err(diag(
                            "UNKNOWN_ENUM_VARIANT",
                            self.node_id,
                            serde_json::json!({"enum": enum_id, "variant": variant}),
                            "use_declared_enum_variant",
                        ));
                    }
                }
                if let Some(p) = payload {
                    self.collect_pattern_bindings(p, out)?;
                }
                Ok(())
            }
        }
    }

    fn check_match_exhaustiveness(&self, arms: &[MatchArm]) -> Result<(), AionDiagnostic> {
        if arms.is_empty() {
            return Err(diag(
                "NON_EXHAUSTIVE_MATCH",
                self.node_id,
                serde_json::json!({"reason": "empty_match"}),
                "add_wildcard_arm",
            ));
        }
        if arms
            .iter()
            .any(|a| matches!(a.pat, Pattern::Wild | Pattern::Bind(_)))
        {
            return Ok(());
        }

        // Check bool exhaustiveness: both true and false covered.
        let mut saw_true = false;
        let mut saw_false = false;
        let all_bool = arms.iter().all(|a| match a.pat {
            Pattern::Lit(ScalarLit::Bool(true)) => {
                saw_true = true;
                true
            }
            Pattern::Lit(ScalarLit::Bool(false)) => {
                saw_false = true;
                true
            }
            _ => false,
        });
        if all_bool && saw_true && saw_false {
            return Ok(());
        }

        // Check known enum exhaustiveness.
        let mut target_enum: Option<&str> = None;
        let mut covered = BTreeSet::new();
        let mut all_enum = true;
        for arm in arms {
            match &arm.pat {
                Pattern::Enum {
                    enum_id,
                    variant,
                    payload,
                } => {
                    match target_enum {
                        None => target_enum = Some(enum_id.as_str()),
                        Some(prev) if prev != enum_id.as_str() => {
                            all_enum = false;
                            break;
                        }
                        Some(_) => {}
                    }
                    let covers_variant = match payload {
                        None => true,
                        Some(inner) => matches!(inner.as_ref(), Pattern::Wild | Pattern::Bind(_)),
                    };
                    if covers_variant {
                        covered.insert(variant.as_str());
                    }
                }
                _ => {
                    all_enum = false;
                    break;
                }
            }
        }
        if all_enum {
            if let Some(eid) = target_enum {
                if let Some(enum_decl) = self.enums.get(eid) {
                    if !enum_decl.exhaustive {
                        return Err(diag(
                            "NON_EXHAUSTIVE_MATCH",
                            self.node_id,
                            serde_json::json!({"enum": eid, "reason": "non_exhaustive_enum_requires_wild"}),
                            "add_wildcard_arm",
                        ));
                    }
                    let missing: Vec<&str> = enum_decl
                        .variants
                        .iter()
                        .map(|v| v.name.as_str())
                        .filter(|v| !covered.contains(v))
                        .collect();
                    if missing.is_empty() {
                        return Ok(());
                    }
                    return Err(diag(
                        "NON_EXHAUSTIVE_MATCH",
                        self.node_id,
                        serde_json::json!({"enum": eid, "missing": missing}),
                        "add_missing_match_arms",
                    ));
                }
            }
        }

        Err(diag(
            "NON_EXHAUSTIVE_MATCH",
            self.node_id,
            serde_json::json!({"reason": "missing_wildcard_arm"}),
            "add_wildcard_arm",
        ))
    }
}

fn stmt_definitely_returns(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Unreachable => true,
        Expr::Let { body, .. } | Expr::SetMut { body, .. } => stmt_definitely_returns(body),
        Expr::Seq { stmts, tail } => {
            stmts.iter().any(stmt_definitely_returns)
                || tail.as_deref().is_some_and(stmt_definitely_returns)
        }
        Expr::If {
            then_branch,
            else_branch,
            ..
        } => else_branch
            .as_deref()
            .is_some_and(|eb| stmt_definitely_returns(then_branch) && stmt_definitely_returns(eb)),
        Expr::Match { arms, .. } => {
            !arms.is_empty() && arms.iter().all(|a| stmt_definitely_returns(&a.body))
        }
        _ => false,
    }
}

fn definitely_returns(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Unreachable => true,
        Expr::Unit | Expr::Break | Expr::Continue | Expr::Assert(_) => false,
        Expr::ForRange { .. } | Expr::While { .. } => false,
        Expr::Let { body, .. } | Expr::SetMut { body, .. } => definitely_returns(body),
        Expr::Seq { stmts, tail } => {
            if stmts.iter().any(stmt_definitely_returns) {
                return true;
            }
            tail.as_deref().is_some_and(definitely_returns)
        }
        Expr::If {
            then_branch,
            else_branch,
            ..
        } => {
            else_branch
                .as_deref()
                .is_some_and(|eb| definitely_returns(then_branch) && definitely_returns(eb))
        }
        Expr::Match { arms, .. } => {
            !arms.is_empty() && arms.iter().all(|a| definitely_returns(&a.body))
        }
        Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::ArrayLit { .. }
        | Expr::StructLit { .. }
        | Expr::Field { .. }
        | Expr::EnumLit { .. }
        | Expr::Call { .. }
        | Expr::SliceView { .. }
        | Expr::IndexGet { .. }
        | Expr::ScalarAlu { .. } => true,
        Expr::SimdLaneOp { op, .. } => op != "vstore",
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
    let nodes = parser.parse_module()?;
    validate_module(&nodes)?;
    Ok(nodes)
}
