// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Conservative sound static bounds prover for slice/array indexing and SIMD `vload`/`vstore`.

use std::collections::{BTreeMap, BTreeSet};

use aion_ir::{Expr, FnNode, ScalarLit, Type};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum IntTerm {
    Const(u64),
    Var(String),
    SliceLen(String),
}

#[derive(Debug, Clone)]
struct BoundEnv {
    slice_vars: BTreeSet<String>,
    array_lens: BTreeMap<String, u64>,
    var_types: BTreeMap<String, Type>,
    le_edges: Vec<(IntTerm, IntTerm)>,
    lt_edges: Vec<(IntTerm, IntTerm)>,
    sum_le_bounds: Vec<(IntTerm, IntTerm, IntTerm)>, // (base, len, cap) => base + len <= cap
    div_u_defs: BTreeMap<String, (IntTerm, u64, u32, u32)>, // (n_term, divisor, res_bits, n_bits)
    lt_div_bounds: Vec<(String, IntTerm, u64, u32)>,        // (var, n_term, divisor, n_bits)
    mul_k_defs: BTreeMap<String, (String, u64, u32)>,       // (idx_var, factor, res_bits)
    add_defs: BTreeMap<String, (IntTerm, IntTerm, u32)>,    // (lhs, rhs, res_bits) non-wrapping
    sub_defs: BTreeMap<String, (IntTerm, IntTerm, u32)>,    // (cap, base, res_bits) non-wrapping
    const_defs: BTreeMap<String, u64>,
    aliases: BTreeMap<String, String>,
    slice_aliases: BTreeMap<String, String>,
}

impl BoundEnv {
    fn new() -> Self {
        Self {
            slice_vars: BTreeSet::new(),
            array_lens: BTreeMap::new(),
            var_types: BTreeMap::new(),
            le_edges: Vec::new(),
            lt_edges: Vec::new(),
            sum_le_bounds: Vec::new(),
            div_u_defs: BTreeMap::new(),
            lt_div_bounds: Vec::new(),
            mul_k_defs: BTreeMap::new(),
            add_defs: BTreeMap::new(),
            sub_defs: BTreeMap::new(),
            const_defs: BTreeMap::new(),
            aliases: BTreeMap::new(),
            slice_aliases: BTreeMap::new(),
        }
    }

    fn resolve_alias(&self, name: &str) -> String {
        let mut cur = name.to_string();
        for _ in 0..64 {
            match self.aliases.get(&cur) {
                Some(next) if next != &cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    }

    fn resolve_slice_alias(&self, name: &str) -> String {
        let mut cur = name.to_string();
        for _ in 0..64 {
            match self.slice_aliases.get(&cur) {
                Some(next) if next != &cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    }

    fn invalidate_var(&mut self, name: &str) {
        self.le_edges
            .retain(|(a, b)| !term_mentions_var(a, name) && !term_mentions_var(b, name));
        self.lt_edges
            .retain(|(a, b)| !term_mentions_var(a, name) && !term_mentions_var(b, name));
        self.sum_le_bounds.retain(|(b, l, c)| {
            !term_mentions_var(b, name)
                && !term_mentions_var(l, name)
                && !term_mentions_var(c, name)
        });
        self.div_u_defs
            .retain(|k, (n, _, _, _)| k != name && !term_mentions_var(n, name));
        self.lt_div_bounds
            .retain(|(v, n, _, _)| v != name && !term_mentions_var(n, name));
        self.mul_k_defs.retain(|k, (v, _, _)| k != name && v != name);
        self.add_defs
            .retain(|k, (a, b, _)| k != name && !term_mentions_var(a, name) && !term_mentions_var(b, name));
        self.sub_defs
            .retain(|k, (c, b, _)| k != name && !term_mentions_var(c, name) && !term_mentions_var(b, name));
        self.const_defs.remove(name);
        self.aliases.retain(|k, v| k != name && v != name);
        self.slice_vars.remove(name);
        self.slice_aliases.retain(|k, v| k != name && v != name);
    }

    fn expr_unsigned_bits(&self, expr: &Expr) -> Option<u32> {
        match expr {
            Expr::Lit(ScalarLit::U8(_)) => Some(8),
            Expr::Lit(ScalarLit::U16(_)) => Some(16),
            Expr::Lit(ScalarLit::U32(_)) => Some(32),
            Expr::Lit(ScalarLit::U64(_)) => Some(64),
            Expr::Ref(name) => {
                let canon = self.resolve_alias(name);
                self.var_types.get(&canon).and_then(unsigned_bits)
            }
            Expr::Field { base, name } if name == "len" => {
                if let Expr::Ref(s) = base.as_ref() {
                    let canon = self.resolve_slice_alias(s);
                    if self.slice_vars.contains(&canon) || self.array_lens.contains_key(&canon) {
                        return Some(64);
                    }
                }
                None
            }
            Expr::ScalarAlu { op, ty, args, .. } => {
                let dst_bits = unsigned_bits(ty)?;
                if op == "cast" && args.len() == 1 {
                    let src_bits = self.expr_unsigned_bits(&args[0])?;
                    if src_bits <= dst_bits {
                        return Some(dst_bits);
                    }
                    None
                } else {
                    Some(dst_bits)
                }
            }
            _ => None,
        }
    }

    fn strip_widening_u_cast<'a>(&self, mut expr: &'a Expr) -> &'a Expr {
        while let Expr::ScalarAlu { op, ty, args, .. } = expr {
            if op == "cast" && args.len() == 1 {
                if let (Some(dst_bits), Some(src_bits)) =
                    (unsigned_bits(ty), self.expr_unsigned_bits(&args[0]))
                {
                    if src_bits <= dst_bits {
                        expr = &args[0];
                        continue;
                    }
                }
            }
            break;
        }
        expr
    }

    fn resolve_var_term(&self, expr: &Expr) -> Option<IntTerm> {
        let unwrapped = self.strip_widening_u_cast(expr);
        if let Some(c) = as_unsigned_lit(unwrapped) {
            return Some(IntTerm::Const(c));
        }
        match unwrapped {
            Expr::Field { base, name } if name == "len" => {
                if let Expr::Ref(s) = base.as_ref() {
                    let canon = self.resolve_slice_alias(s);
                    if let Some(&len) = self.array_lens.get(&canon) {
                        return Some(IntTerm::Const(len));
                    }
                    if self.slice_vars.contains(&canon) {
                        return Some(IntTerm::SliceLen(canon));
                    }
                }
                None
            }
            Expr::Ref(name) => {
                let canon = self.resolve_alias(name);
                if let Some(&c) = self.const_defs.get(&canon) {
                    return Some(IntTerm::Const(c));
                }
                if self.var_types.get(&canon).and_then(unsigned_bits).is_some() {
                    return Some(IntTerm::Var(canon));
                }
                None
            }
            _ => None,
        }
    }

    fn record_le_fact(&mut self, lhs: &Expr, rhs: &Expr) {
        if let (Some(a), Some(b)) = (self.resolve_var_term(lhs), self.resolve_var_term(rhs)) {
            self.le_edges.push((a.clone(), b));
            if let Expr::Ref(rhs_name) = self.strip_widening_u_cast(rhs) {
                let canon = self.resolve_alias(rhs_name);
                if let Some((cap, base, _)) = self.sub_defs.get(&canon) {
                    self.sum_le_bounds.push((base.clone(), a.clone(), cap.clone()));
                }
            }
        }
        // `len <= cap - op` (with non-wrapping `sub`) implies `op + len <= cap`.
        if let Some(len_term) = self.resolve_var_term(lhs) {
            let rhs_unwrapped = self.strip_widening_u_cast(rhs);
            if let Some((cap, base, _)) = match_sub_terms(self, rhs_unwrapped) {
                self.sum_le_bounds.push((base, len_term, cap));
            }
        }
        // `op + len <= cap` (with non-wrapping `add`) implies `op + len <= cap`.
        if let Some(cap_term) = self.resolve_var_term(rhs) {
            let lhs_unwrapped = self.strip_widening_u_cast(lhs);
            if let Some((a, b, _)) = match_add_terms(self, lhs_unwrapped) {
                self.sum_le_bounds.push((a, b, cap_term));
            }
        }
    }

    fn record_lt_fact(&mut self, lhs: &Expr, rhs: &Expr) {
        if let (Some(a), Some(b)) = (self.resolve_var_term(lhs), self.resolve_var_term(rhs)) {
            self.lt_edges.push((a.clone(), b));
            if let Expr::Ref(rhs_name) = self.strip_widening_u_cast(rhs) {
                let canon = self.resolve_alias(rhs_name);
                if let Some((cap, base, _)) = self.sub_defs.get(&canon) {
                    self.sum_le_bounds.push((base.clone(), a, cap.clone()));
                }
            }
        }
        if let Some(IntTerm::Var(i_var)) = self.resolve_var_term(lhs) {
            let rhs_unwrapped = self.strip_widening_u_cast(rhs);
            if let Some(div_bits) = self.expr_unsigned_bits(rhs_unwrapped) {
                if let Some((n_term, d, n_bits)) = match_div_u_expr(self, rhs_unwrapped, div_bits) {
                    self.lt_div_bounds.push((i_var, n_term, d, n_bits));
                }
            }
        }
        // `len < cap - op` implies `op + len < cap`, hence `op + len <= cap`.
        if let Some(len_term) = self.resolve_var_term(lhs) {
            let rhs_unwrapped = self.strip_widening_u_cast(rhs);
            if let Some((cap, base, _)) = match_sub_terms(self, rhs_unwrapped) {
                self.sum_le_bounds.push((base, len_term, cap));
            }
        }
        // `op + len < cap` implies `op + len <= cap`.
        if let Some(cap_term) = self.resolve_var_term(rhs) {
            let lhs_unwrapped = self.strip_widening_u_cast(lhs);
            if let Some((a, b, _)) = match_add_terms(self, lhs_unwrapped) {
                self.sum_le_bounds.push((a, b, cap_term));
            }
        }
    }

    fn add_condition_facts(&mut self, expr: &Expr) {
        let Expr::ScalarAlu { op, ty, args, .. } = expr else {
            return;
        };
        if *ty != Type::Bool {
            return;
        }
        match op.as_str() {
            "and" if args.len() == 2 => {
                self.add_condition_facts(&args[0]);
                self.add_condition_facts(&args[1]);
            }
            "le_u" if args.len() == 2 => {
                self.record_le_fact(&args[0], &args[1]);
            }
            "lt_u" if args.len() == 2 => {
                self.record_lt_fact(&args[0], &args[1]);
            }
            "ge_u" if args.len() == 2 => {
                self.record_le_fact(&args[1], &args[0]);
            }
            "gt_u" if args.len() == 2 => {
                self.record_lt_fact(&args[1], &args[0]);
            }
            "eq" if args.len() == 2 => {
                self.record_le_fact(&args[0], &args[1]);
                self.record_le_fact(&args[1], &args[0]);
            }
            _ => {}
        }
    }

    fn add_negated_condition_facts(&mut self, expr: &Expr) {
        let Expr::ScalarAlu { op, ty, args, .. } = expr else {
            return;
        };
        if *ty != Type::Bool {
            return;
        }
        match op.as_str() {
            "not" if args.len() == 1 => {
                self.add_condition_facts(&args[0]);
            }
            "or" if args.len() == 2 => {
                self.add_negated_condition_facts(&args[0]);
                self.add_negated_condition_facts(&args[1]);
            }
            "lt_u" if args.len() == 2 => {
                self.record_le_fact(&args[1], &args[0]);
            }
            "le_u" if args.len() == 2 => {
                self.record_lt_fact(&args[1], &args[0]);
            }
            "gt_u" if args.len() == 2 => {
                self.record_le_fact(&args[0], &args[1]);
            }
            "ge_u" if args.len() == 2 => {
                self.record_lt_fact(&args[0], &args[1]);
            }
            _ => {}
        }
    }

    fn collect_known_consts(&self, target: &IntTerm) -> Vec<u64> {
        let mut consts = BTreeSet::new();
        if let IntTerm::Const(c) = target {
            consts.insert(*c);
        }
        for (a, b) in self.le_edges.iter().chain(self.lt_edges.iter()) {
            if let IntTerm::Const(c) = a {
                consts.insert(*c);
            }
            if let IntTerm::Const(c) = b {
                consts.insert(*c);
            }
        }
        consts.into_iter().collect()
    }

    fn can_prove_rel(&self, start: &IntTerm, target: &IntTerm, need_strict: bool) -> bool {
        if !need_strict && start == target {
            return true;
        }
        if let (IntTerm::Const(a), IntTerm::Const(b)) = (start, target) {
            return if need_strict { a < b } else { a <= b };
        }

        let known_consts = self.collect_known_consts(target);
        // Map term -> best strictness achieved (true means strict `<` reached).
        let mut visited: BTreeMap<IntTerm, bool> = BTreeMap::new();
        let mut work: Vec<(IntTerm, bool)> = vec![(start.clone(), false)];
        visited.insert(start.clone(), false);

        while let Some((cur, is_strict)) = work.pop() {
            if &cur == target && (!need_strict || is_strict) {
                return true;
            }

            if let IntTerm::Const(c1) = cur {
                for &c2 in &known_consts {
                    if c2 > c1 {
                        let next_strict = true;
                        let next = IntTerm::Const(c2);
                        let should_push = match visited.get(&next) {
                            None => true,
                            Some(&prev) => next_strict && !prev,
                        };
                        if should_push {
                            visited.insert(next.clone(), next_strict);
                            work.push((next, next_strict));
                        }
                    }
                }
            }

            for (u, v) in &self.le_edges {
                if u == &cur {
                    let should_push = match visited.get(v) {
                        None => true,
                        Some(&prev) => is_strict && !prev,
                    };
                    if should_push {
                        visited.insert(v.clone(), is_strict);
                        work.push((v.clone(), is_strict));
                    }
                }
            }

            for (u, v) in &self.lt_edges {
                if u == &cur {
                    let next_strict = true;
                    let should_push = match visited.get(v) {
                        None => true,
                        Some(&prev) => next_strict && !prev,
                    };
                    if should_push {
                        visited.insert(v.clone(), next_strict);
                        work.push((v.clone(), next_strict));
                    }
                }
            }
        }
        false
    }

    fn can_prove_le(&self, a: &IntTerm, b: &IntTerm) -> bool {
        self.can_prove_rel(a, b, false)
    }

    fn can_prove_lt(&self, a: &IntTerm, b: &IntTerm) -> bool {
        if let IntTerm::Const(c) = a {
            if let Some(c1) = c.checked_add(1) {
                if self.can_prove_le(&IntTerm::Const(c1), b) {
                    return true;
                }
            }
        }
        self.can_prove_rel(a, b, true)
    }

    fn slice_len_term(&self, slice_name: &str) -> Option<IntTerm> {
        let canon = self.resolve_slice_alias(slice_name);
        if let Some(&len) = self.array_lens.get(&canon) {
            return Some(IntTerm::Const(len));
        }
        if self.slice_vars.contains(&canon) {
            return Some(IntTerm::SliceLen(canon));
        }
        None
    }

    fn prove_mul_div_bound(
        &self,
        i_var: &str,
        m: u64,
        mul_bits: u32,
        span: u64,
        len_term: &IntTerm,
    ) -> bool {
        if m == 0 || span > m {
            return false;
        }
        let i_term = IntTerm::Var(i_var.to_string());
        for (q_var, (n_term, d, _res_bits, n_bits)) in &self.div_u_defs {
            if *d >= m
                && *n_bits <= mul_bits
                && self.can_prove_lt(&i_term, &IntTerm::Var(q_var.clone()))
                && self.can_prove_le(n_term, len_term)
            {
                return true;
            }
        }
        for (v, n_term, d, n_bits) in &self.lt_div_bounds {
            if v == i_var
                && *d >= m
                && *n_bits <= mul_bits
                && self.can_prove_le(n_term, len_term)
            {
                return true;
            }
        }
        false
    }

    fn prove_sum_in_bounds(
        &self,
        a: &IntTerm,
        b: &IntTerm,
        span: u64,
        len_term: &IntTerm,
    ) -> bool {
        if span == 0 {
            return true;
        }
        for (base, bound_len, cap) in &self.sum_le_bounds {
            if !self.can_prove_le(cap, len_term) {
                continue;
            }
            for (x, y) in [(a, b), (b, a)] {
                if !self.can_prove_le(x, base) {
                    continue;
                }
                if span == 1 && self.can_prove_lt(y, bound_len) {
                    return true;
                }
                if let IntTerm::Const(k) = y {
                    if let Some(total) = k.checked_add(span) {
                        if self.can_prove_le(&IntTerm::Const(total), bound_len) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn prove_range_in_bounds(&self, slice_name: &str, idx_expr: &Expr, span: u64) -> bool {
        if span == 0 {
            return true;
        }
        let Some(len_term) = self.slice_len_term(slice_name) else {
            return false;
        };
        let unwrapped = self.strip_widening_u_cast(idx_expr);

        // 1. Constant index `k`: need `k + span <= len`.
        if let Some(k) = as_unsigned_lit(unwrapped) {
            let Some(end) = k.checked_add(span) else {
                return false;
            };
            return self.can_prove_le(&IntTerm::Const(end), &len_term);
        }

        // 2. Variable index `v` (direct scalar bound, `v = i * m`, or `v = base + idx`).
        if let Expr::Ref(name) = unwrapped {
            let canon = self.resolve_alias(name);
            if let Some(&k) = self.const_defs.get(&canon) {
                let Some(end) = k.checked_add(span) else {
                    return false;
                };
                return self.can_prove_le(&IntTerm::Const(end), &len_term);
            }
            if span == 1 && self.var_types.get(&canon).and_then(unsigned_bits).is_some() {
                if self.can_prove_lt(&IntTerm::Var(canon.clone()), &len_term) {
                    return true;
                }
            }
            if let Some((i_var, m, mul_bits)) = self.mul_k_defs.get(&canon) {
                if self.prove_mul_div_bound(i_var, *m, *mul_bits, span, &len_term) {
                    return true;
                }
            }
            if let Some((a, b, _add_bits)) = self.add_defs.get(&canon) {
                if self.prove_sum_in_bounds(a, b, span, &len_term) {
                    return true;
                }
            }
            if self.var_types.get(&canon).and_then(unsigned_bits).is_some()
                && self.prove_sum_in_bounds(
                    &IntTerm::Var(canon),
                    &IntTerm::Const(0),
                    span,
                    &len_term,
                )
            {
                return true;
            }
            return false;
        }

        // 3. Inline `alu::mul(i, m)` or `alu::mul(m, i)`.
        if let Some(mul_bits) = self.expr_unsigned_bits(unwrapped) {
            if let Some((i_var, m)) = match_mul_k_expr(self, unwrapped, mul_bits) {
                if self.prove_mul_div_bound(&i_var, m, mul_bits, span, &len_term) {
                    return true;
                }
            }
        }

        // 4. Inline non-wrapping `alu::add(base, const_off)` or `alu::add(base, idx)`.
        if let Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            ..
        } = unwrapped
        {
            if op == "add"
                && args.len() == 2
                && unsigned_bits(ty).is_some()
                && matches!(overflow.as_deref(), None | Some("trap"))
            {
                if let Some(off) = as_unsigned_lit(&args[1]) {
                    if let Some(total) = off.checked_add(span) {
                        if self.prove_range_in_bounds(slice_name, &args[0], total) {
                            return true;
                        }
                    }
                }
                if let Some(off) = as_unsigned_lit(&args[0]) {
                    if let Some(total) = off.checked_add(span) {
                        if self.prove_range_in_bounds(slice_name, &args[1], total) {
                            return true;
                        }
                    }
                }
                if let Some((a, b, _add_bits)) = match_add_terms(self, unwrapped) {
                    if self.prove_sum_in_bounds(&a, &b, span, &len_term) {
                        return true;
                    }
                }
            }
        }

        false
    }
}

fn unsigned_bits(ty: &Type) -> Option<u32> {
    match ty {
        Type::U8 => Some(8),
        Type::U16 => Some(16),
        Type::U32 => Some(32),
        Type::U64 => Some(64),
        _ => None,
    }
}

fn as_unsigned_lit(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Lit(ScalarLit::U8(v)) => Some(u64::from(*v)),
        Expr::Lit(ScalarLit::U16(v)) => Some(u64::from(*v)),
        Expr::Lit(ScalarLit::U32(v)) => Some(u64::from(*v)),
        Expr::Lit(ScalarLit::U64(v)) => Some(*v),
        _ => None,
    }
}

fn term_mentions_var(term: &IntTerm, name: &str) -> bool {
    match term {
        IntTerm::Var(v) | IntTerm::SliceLen(v) => v == name,
        IntTerm::Const(_) => false,
    }
}

fn invalidate_pattern_binds(pat: &aion_ir::Pattern, env: &mut BoundEnv) {
    match pat {
        aion_ir::Pattern::Wild | aion_ir::Pattern::Lit(_) => {}
        aion_ir::Pattern::Bind(name) => env.invalidate_var(name),
        aion_ir::Pattern::Enum { payload, .. } => {
            if let Some(inner) = payload {
                invalidate_pattern_binds(inner, env);
            }
        }
    }
}

fn match_div_u_expr(env: &BoundEnv, expr: &Expr, res_bits: u32) -> Option<(IntTerm, u64, u32)> {
    let Expr::ScalarAlu { op, ty, args, .. } = expr else {
        return None;
    };
    if op != "div_u" || args.len() != 2 {
        return None;
    }
    let op_bits = unsigned_bits(ty)?;
    if op_bits != res_bits {
        return None;
    }
    let d = as_unsigned_lit(&args[1])?;
    if d == 0 {
        return None;
    }
    let n_bits = env.expr_unsigned_bits(&args[0])?;
    if n_bits > op_bits {
        return None;
    }
    let n_term = env.resolve_var_term(&args[0])?;
    Some((n_term, d, n_bits))
}

fn match_add_terms(env: &BoundEnv, expr: &Expr) -> Option<(IntTerm, IntTerm, u32)> {
    let Expr::ScalarAlu {
        op,
        ty,
        args,
        overflow,
        ..
    } = expr
    else {
        return None;
    };
    if op != "add" || args.len() != 2 || !matches!(overflow.as_deref(), None | Some("trap")) {
        return None;
    }
    let op_bits = unsigned_bits(ty)?;
    let b0 = env.expr_unsigned_bits(&args[0])?;
    let b1 = env.expr_unsigned_bits(&args[1])?;
    if b0 > op_bits || b1 > op_bits {
        return None;
    }
    let t0 = env.resolve_var_term(&args[0])?;
    let t1 = env.resolve_var_term(&args[1])?;
    Some((t0, t1, op_bits))
}

fn match_sub_terms(env: &BoundEnv, expr: &Expr) -> Option<(IntTerm, IntTerm, u32)> {
    let Expr::ScalarAlu {
        op,
        ty,
        args,
        overflow,
        ..
    } = expr
    else {
        return None;
    };
    if op != "sub" || args.len() != 2 || !matches!(overflow.as_deref(), None | Some("trap")) {
        return None;
    }
    let op_bits = unsigned_bits(ty)?;
    let b0 = env.expr_unsigned_bits(&args[0])?;
    let b1 = env.expr_unsigned_bits(&args[1])?;
    if b0 > op_bits || b1 > op_bits {
        return None;
    }
    let cap = env.resolve_var_term(&args[0])?;
    let base = env.resolve_var_term(&args[1])?;
    Some((cap, base, op_bits))
}

fn match_mul_k_expr(env: &BoundEnv, expr: &Expr, res_bits: u32) -> Option<(String, u64)> {
    let Expr::ScalarAlu { op, ty, args, .. } = expr else {
        return None;
    };
    if op != "mul" || args.len() != 2 {
        return None;
    }
    let op_bits = unsigned_bits(ty)?;
    if op_bits != res_bits {
        return None;
    }
    if let Some(m) = as_unsigned_lit(&args[1]) {
        if m >= 1 {
            if let Some(IntTerm::Var(v)) = env.resolve_var_term(&args[0]) {
                return Some((v, m));
            }
        }
    }
    if let Some(m) = as_unsigned_lit(&args[0]) {
        if m >= 1 {
            if let Some(IntTerm::Var(v)) = env.resolve_var_term(&args[1]) {
                return Some((v, m));
            }
        }
    }
    None
}

fn always_exits(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break | Expr::Continue | Expr::Unreachable => true,
        Expr::Let { body, .. } | Expr::SetMut { body, .. } => always_exits(body),
        Expr::Seq { stmts, tail } => {
            stmts.iter().any(always_exits) || tail.as_deref().is_some_and(always_exits)
        }
        Expr::If {
            then_branch,
            else_branch: Some(eb),
            ..
        } => always_exits(then_branch) && always_exits(eb),
        Expr::Match { arms, .. } => {
            !arms.is_empty() && arms.iter().all(|a| always_exits(&a.body))
        }
        _ => false,
    }
}

fn collect_assigned_vars(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Unit
        | Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Unreachable => {}
        Expr::ArrayLit { elems, .. } => {
            for e in elems {
                collect_assigned_vars(e, out);
            }
        }
        Expr::Call { args, .. }
        | Expr::ScalarAlu { args, .. }
        | Expr::SimdLaneOp { args, .. } => {
            for a in args {
                collect_assigned_vars(a, out);
            }
        }
        Expr::SliceView {
            base, offset, len, ..
        } => {
            collect_assigned_vars(base, out);
            collect_assigned_vars(offset, out);
            collect_assigned_vars(len, out);
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_assigned_vars(cond, out);
            collect_assigned_vars(then_branch, out);
            if let Some(eb) = else_branch {
                collect_assigned_vars(eb, out);
            }
        }
        Expr::Let { val, body, .. } => {
            collect_assigned_vars(val, out);
            collect_assigned_vars(body, out);
        }
        Expr::Return(e) | Expr::Assert(e) => collect_assigned_vars(e, out),
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                collect_assigned_vars(s, out);
            }
            if let Some(t) = tail {
                collect_assigned_vars(t, out);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_assigned_vars(v, out);
            }
        }
        Expr::Field { base, .. } => collect_assigned_vars(base, out),
        Expr::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                collect_assigned_vars(p, out);
            }
        }
        Expr::Match { scrutinee, arms } => {
            collect_assigned_vars(scrutinee, out);
            for a in arms {
                collect_assigned_vars(&a.body, out);
            }
        }
        Expr::IndexGet { base, index, .. } => {
            collect_assigned_vars(base, out);
            collect_assigned_vars(index, out);
        }
        Expr::SetMut {
            target,
            index,
            val,
            body,
            ..
        } => {
            if index.is_none() {
                out.insert(target.clone());
            }
            if let Some(idx) = index {
                collect_assigned_vars(idx, out);
            }
            collect_assigned_vars(val, out);
            collect_assigned_vars(body, out);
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
            collect_assigned_vars(start, out);
            collect_assigned_vars(end, out);
            if let Some(s) = step {
                collect_assigned_vars(s, out);
            }
            if let Some(inv) = invariant {
                collect_assigned_vars(inv, out);
            }
            if let Some(dec) = decreases {
                collect_assigned_vars(dec, out);
            }
            collect_assigned_vars(body, out);
        }
        Expr::While {
            invariant,
            decreases,
            cond,
            body,
            ..
        } => {
            if let Some(inv) = invariant {
                collect_assigned_vars(inv, out);
            }
            collect_assigned_vars(decreases, out);
            collect_assigned_vars(cond, out);
            collect_assigned_vars(body, out);
        }
    }
}

fn check_expr(expr: &Expr, env: &mut BoundEnv, accesses: &mut usize) -> bool {
    match expr {
        Expr::Unit
        | Expr::Ref(_)
        | Expr::Lit(_)
        | Expr::ByteLit(_)
        | Expr::Break
        | Expr::Continue
        | Expr::Unreachable => true,
        Expr::ArrayLit { elems, .. } => elems.iter().all(|e| check_expr(e, env, accesses)),
        Expr::Call { args, .. } | Expr::ScalarAlu { args, .. } => {
            args.iter().all(|a| check_expr(a, env, accesses))
        }
        Expr::SliceView {
            base, offset, len, ..
        } => {
            check_expr(base, env, accesses)
                && check_expr(offset, env, accesses)
                && check_expr(len, env, accesses)
        }
        Expr::SimdLaneOp {
            op, lanes, args, ..
        } => {
            for a in args {
                if !check_expr(a, env, accesses) {
                    return false;
                }
            }
            match op.as_str() {
                "vload" if args.len() == 2 => {
                    *accesses += 1;
                    let Expr::Ref(slice_name) = &args[0] else {
                        return false;
                    };
                    env.prove_range_in_bounds(slice_name, &args[1], u64::from(*lanes))
                }
                "vstore" if args.len() == 3 => {
                    *accesses += 1;
                    let Expr::Ref(slice_name) = &args[0] else {
                        return false;
                    };
                    env.prove_range_in_bounds(slice_name, &args[1], u64::from(*lanes))
                }
                "vload" | "vstore" => {
                    *accesses += 1;
                    false
                }
                _ => true,
            }
        }
        Expr::IndexGet { base, index, .. } => {
            if !check_expr(base, env, accesses) || !check_expr(index, env, accesses) {
                return false;
            }
            *accesses += 1;
            let Expr::Ref(slice_name) = base.as_ref() else {
                return false;
            };
            env.prove_range_in_bounds(slice_name, index, 1)
        }
        Expr::SetMut {
            target,
            index,
            val,
            body,
            ..
        } => {
            if !check_expr(val, env, accesses) {
                return false;
            }
            if let Some(idx_expr) = index {
                if !check_expr(idx_expr, env, accesses) {
                    return false;
                }
                *accesses += 1;
                if !env.prove_range_in_bounds(target, idx_expr, 1) {
                    return false;
                }
            } else {
                env.invalidate_var(target);
            }
            check_expr(body, env, accesses)
        }
        Expr::Assert(inner) => {
            if !check_expr(inner, env, accesses) {
                return false;
            }
            env.add_condition_facts(inner);
            true
        }
        Expr::Return(inner) => check_expr(inner, env, accesses),
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            if !check_expr(cond, env, accesses) {
                return false;
            }
            let mut then_env = env.clone();
            then_env.add_condition_facts(cond);
            if !check_expr(then_branch, &mut then_env, accesses) {
                return false;
            }
            if let Some(eb) = else_branch {
                let mut else_env = env.clone();
                else_env.add_negated_condition_facts(cond);
                if !check_expr(eb, &mut else_env, accesses) {
                    return false;
                }
            } else if always_exits(then_branch) {
                env.add_negated_condition_facts(cond);
                return true;
            }
            let mut assigned = BTreeSet::new();
            collect_assigned_vars(then_branch, &mut assigned);
            if let Some(eb) = else_branch {
                collect_assigned_vars(eb, &mut assigned);
            }
            for v in assigned {
                env.invalidate_var(&v);
            }
            true
        }
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => {
            if !check_expr(val, env, accesses) {
                return false;
            }
            env.invalidate_var(name);
            env.slice_vars.remove(name);
            env.slice_aliases.remove(name);
            env.array_lens.remove(name);
            env.var_types.remove(name);

            match ty {
                Type::Slice { .. } | Type::SliceMut { .. } => {
                    if let Expr::Ref(src) = val.as_ref() {
                        let canon = env.resolve_slice_alias(src);
                        if env.slice_vars.contains(&canon) {
                            env.slice_aliases.insert(name.clone(), canon);
                        }
                    }
                }
                Type::Array { len, .. } => {
                    env.array_lens.insert(name.clone(), u64::from(*len));
                }
                _ => {
                    if let Some(res_bits) = unsigned_bits(ty) {
                        env.var_types.insert(name.clone(), ty.clone());
                        if !is_mut {
                            let unwrapped = env.strip_widening_u_cast(val);
                            if let Some(k) = as_unsigned_lit(unwrapped) {
                                env.const_defs.insert(name.clone(), k);
                            } else if let Expr::Ref(src) = unwrapped {
                                let canon = env.resolve_alias(src);
                                if env.var_types.get(&canon).and_then(unsigned_bits).is_some() {
                                    env.aliases.insert(name.clone(), canon);
                                }
                            } else if let Some((n_term, d, n_bits)) =
                                match_div_u_expr(env, unwrapped, res_bits)
                            {
                                env.div_u_defs
                                    .insert(name.clone(), (n_term, d, res_bits, n_bits));
                            } else if let Some((idx_var, m)) =
                                match_mul_k_expr(env, unwrapped, res_bits)
                            {
                                env.mul_k_defs.insert(name.clone(), (idx_var, m, res_bits));
                            } else if let Some((a, b, add_bits)) = match_add_terms(env, unwrapped) {
                                env.add_defs.insert(name.clone(), (a, b, add_bits));
                            } else if let Some((cap, base, sub_bits)) =
                                match_sub_terms(env, unwrapped)
                            {
                                env.sub_defs.insert(name.clone(), (cap, base, sub_bits));
                            } else if let Some(t) = env.resolve_var_term(unwrapped) {
                                let vt = IntTerm::Var(name.clone());
                                env.le_edges.push((vt.clone(), t.clone()));
                                env.le_edges.push((t, vt));
                            }
                        }
                    }
                }
            }
            check_expr(body, env, accesses)
        }
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                if !check_expr(s, env, accesses) {
                    return false;
                }
            }
            if let Some(t) = tail {
                if !check_expr(t, env, accesses) {
                    return false;
                }
            }
            true
        }
        Expr::StructLit { fields, .. } => fields.iter().all(|(_, v)| check_expr(v, env, accesses)),
        Expr::Field { base, .. } => check_expr(base, env, accesses),
        Expr::EnumLit { payload, .. } => payload
            .as_deref()
            .is_none_or(|p| check_expr(p, env, accesses)),
        Expr::Match { scrutinee, arms } => {
            if !check_expr(scrutinee, env, accesses) {
                return false;
            }
            let mut assigned = BTreeSet::new();
            for arm in arms {
                let mut arm_env = env.clone();
                invalidate_pattern_binds(&arm.pat, &mut arm_env);
                if !check_expr(&arm.body, &mut arm_env, accesses) {
                    return false;
                }
                collect_assigned_vars(&arm.body, &mut assigned);
            }
            for v in assigned {
                env.invalidate_var(&v);
            }
            true
        }
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            invariant,
            decreases,
            body,
            ..
        } => {
            if !check_expr(start, env, accesses) || !check_expr(end, env, accesses) {
                return false;
            }
            if let Some(s) = step {
                if !check_expr(s, env, accesses) {
                    return false;
                }
            }
            if let Some(inv) = invariant {
                if !check_expr(inv, env, accesses) {
                    return false;
                }
            }
            if let Some(dec) = decreases {
                if !check_expr(dec, env, accesses) {
                    return false;
                }
            }

            let mut assigned = BTreeSet::new();
            collect_assigned_vars(body, &mut assigned);

            let mut loop_env = env.clone();
            for v in &assigned {
                loop_env.invalidate_var(v);
            }
            loop_env.invalidate_var(var);

            let step_ok = match step {
                None => true,
                Some(s) => as_unsigned_lit(s).is_some_and(|k| k >= 1),
            };
            if unsigned_bits(ty).is_some() && step_ok && !assigned.contains(var) {
                loop_env.var_types.insert(var.clone(), ty.clone());
                let unwrapped_end = loop_env.strip_widening_u_cast(end);
                if let Some(end_bits) = loop_env.expr_unsigned_bits(unwrapped_end) {
                    if let Some((n_term, d, n_bits)) =
                        match_div_u_expr(&loop_env, unwrapped_end, end_bits)
                    {
                        loop_env
                            .lt_div_bounds
                            .push((var.clone(), n_term, d, n_bits));
                    }
                }
                if let Some(end_term) = loop_env.resolve_var_term(end) {
                    loop_env
                        .lt_edges
                        .push((IntTerm::Var(var.clone()), end_term));
                }
            }

            let ok = check_expr(body, &mut loop_env, accesses);
            for v in assigned {
                env.invalidate_var(&v);
            }
            ok
        }
        Expr::While {
            invariant,
            decreases,
            cond,
            body,
            ..
        } => {
            let mut assigned = BTreeSet::new();
            collect_assigned_vars(body, &mut assigned);
            for v in &assigned {
                env.invalidate_var(v);
            }
            if let Some(inv) = invariant {
                if !check_expr(inv, env, accesses) {
                    return false;
                }
            }
            if !check_expr(decreases, env, accesses) || !check_expr(cond, env, accesses) {
                return false;
            }
            let mut loop_env = env.clone();
            loop_env.add_condition_facts(cond);
            check_expr(body, &mut loop_env, accesses)
        }
    }
}

/// Sound conservative static check confirming that `node.body` contains at least one
/// slice/array indexing or SIMD `vload`/`vstore` access AND every such access is provably
/// within bounds via `@requires`, loop guards, `assert`, or early-return bounds checks.
pub fn has_proved_static_slice_bounds(node: &FnNode) -> bool {
    let mut env = BoundEnv::new();
    for p in &node.inputs {
        match &p.ty {
            Type::Slice { .. } | Type::SliceMut { .. } => {
                env.slice_vars.insert(p.name.clone());
            }
            Type::Array { len, .. } => {
                env.array_lens.insert(p.name.clone(), u64::from(*len));
            }
            _ => {
                if unsigned_bits(&p.ty).is_some() {
                    env.var_types.insert(p.name.clone(), p.ty.clone());
                }
            }
        }
    }
    for req in &node.requires {
        env.add_condition_facts(req);
    }
    let mut accesses = 0usize;
    let ok = check_expr(&node.body, &mut env, &mut accesses);
    ok && accesses > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{TopNode, parse_aion_module};

    fn parse_fn(src: &str) -> FnNode {
        let nodes = parse_aion_module(src).expect("valid aion fn");
        match nodes.into_iter().next().expect("one node") {
            TopNode::Fn(f) => f,
            _ => panic!("expected Fn"),
        }
    }

    #[test]
    fn proves_scalar_loop_with_requires() {
        let f = parse_fn(
            "\
@epoch(1)
@intent(\"Bounded dot\")
@provenance(human,1,t)
@effects(pure)
@requires(alu::and<bool>(alu::le_u<bool>(alu::cast<u64>(n),a.len),alu::le_u<bool>(alu::cast<u64>(n),b.len)))
@fp(strict)
fn vec.dot_proved(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32{
  let mut acc:f32=f32(0.0);
  for i:u32 in u32(0)..n{
    let ai:f32=a[i]:f32;
    let bi:f32=b[i]:f32;
    set acc=alu::fma<f32>(ai,bi,acc)[rounding=rn];
  }
  return acc;
}
",
        );
        assert!(has_proved_static_slice_bounds(&f));
    }

    #[test]
    fn rejects_scalar_loop_without_requires() {
        let f = parse_fn(
            "\
@epoch(1)
@intent(\"Unbounded dot\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn vec.dot_unproved(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32{
  let mut acc:f32=f32(0.0);
  for i:u32 in u32(0)..n{
    let ai:f32=a[i]:f32;
    let bi:f32=b[i]:f32;
    set acc=alu::fma<f32>(ai,bi,acc)[rounding=rn];
  }
  return acc;
}
",
        );
        assert!(!has_proved_static_slice_bounds(&f));
    }

    #[test]
    fn proves_simd_div_u_loop_with_tail_and_requires() {
        let f = parse_fn(
            "\
@epoch(1)
@intent(\"Bounded SIMD dot\")
@provenance(human,1,t)
@effects(pure)
@requires(alu::and<bool>(alu::le_u<bool>(alu::cast<u64>(n),a.len),alu::le_u<bool>(alu::cast<u64>(n),b.len)))
@fp(strict)
fn vec.dot_simd_proved(a:Slice<f32>,b:Slice<f32>,n:u32)->out:f32{
  let n_vec:u32=alu::div_u<u32>(n,u32(16));
  let tail_start:u32=alu::mul<u32>(n_vec,u32(16))[overflow=trap];
  let mut vacc:Vec<f32,16>=simd::vsplat<f32,16>(f32(0.0));
  for i:u32 in u32(0)..n_vec{
    let base:u32=alu::mul<u32>(i,u32(16))[overflow=trap];
    let va:Vec<f32,16>=simd::vload<f32,16>(a,base);
    let vb:Vec<f32,16>=simd::vload<f32,16>(b,base);
    set vacc=simd::vfma<f32,16>(va,vb,vacc)[rounding=rn];
  }
  let mut acc:f32=simd::vreduce_add<f32,16>(vacc);
  for j:u32 in tail_start..n{
    let aj:f32=a[j]:f32;
    let bj:f32=b[j]:f32;
    set acc=alu::fma<f32>(aj,bj,acc)[rounding=rn];
  }
  return acc;
}
",
        );
        assert!(has_proved_static_slice_bounds(&f));
    }

    #[test]
    fn rejects_simd_divisor_smaller_than_lanes() {
        let f = parse_fn(
            "\
@epoch(1)
@intent(\"Bad SIMD divisor\")
@provenance(human,1,t)
@effects(pure)
@requires(alu::le_u<bool>(alu::cast<u64>(n),a.len))
@fp(strict)
fn vec.bad_div(a:Slice<f32>,n:u32)->out:f32{
  let n_vec:u32=alu::div_u<u32>(n,u32(8));
  let mut vacc:Vec<f32,16>=simd::vsplat<f32,16>(f32(0.0));
  for i:u32 in u32(0)..n_vec{
    let base:u32=alu::mul<u32>(i,u32(16))[overflow=trap];
    let va:Vec<f32,16>=simd::vload<f32,16>(a,base);
    set vacc=simd::vadd<f32,16>(vacc,va)[rounding=rn];
  }
  return simd::vreduce_add<f32,16>(vacc);
}
",
        );
        assert!(!has_proved_static_slice_bounds(&f));
    }

    #[test]
    fn proves_early_return_guard_and_rejects_oob_const_and_no_access() {
        let ok = parse_fn(
            "\
@epoch(1)
@intent(\"Guarded header write\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.hdr_ok(dst:SliceMut<u8>)->out:u32{
  if(alu::lt_u<bool>(dst.len,u64(4))){
    return u32(0);
  }
  set dst[u32(0)]=u8(1);
  set dst[u32(3)]=u8(2);
  return u32(4);
}
",
        );
        assert!(has_proved_static_slice_bounds(&ok));

        let oob = parse_fn(
            "\
@epoch(1)
@intent(\"OOB header write\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.hdr_oob(dst:SliceMut<u8>)->out:u32{
  if(alu::lt_u<bool>(dst.len,u64(4))){
    return u32(0);
  }
  set dst[u32(4)]=u8(1);
  return u32(4);
}
",
        );
        assert!(!has_proved_static_slice_bounds(&oob));

        let scalar_only = parse_fn(
            "\
@epoch(1)
@intent(\"No slices\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn math.id(x:i32)->out:i32{
  return x;
}
",
        );
        assert!(!has_proved_static_slice_bounds(&scalar_only));
    }

    #[test]
    fn proves_guarded_sub_copy_loop_and_rejects_unguarded_or_off_by_one() {
        let ok = parse_fn(
            "\
@epoch(1)
@intent(\"Guarded scalar offset copy\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.copy_guarded(src:Slice<u8>,dst:SliceMut<u8>,ip:u32,op:u32,src_len:u32,dst_cap:u32,len:u32)->out:i32{
  if(alu::gt_u<bool>(alu::cast<u64>(src_len),src.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(alu::cast<u64>(dst_cap),dst.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(src_len,ip)[overflow=trap])){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(dst_cap,op)[overflow=trap])){
    return i32(-1);
  }
  for i:u32 in u32(0)..len{
    let si:u32=alu::add<u32>(ip,i)[overflow=trap];
    let di:u32=alu::add<u32>(op,i)[overflow=trap];
    let b:u8=src[si]:u8;
    set dst[di]=b;
  }
  return i32(0);
}
",
        );
        assert!(has_proved_static_slice_bounds(&ok));

        let unguarded = parse_fn(
            "\
@epoch(1)
@intent(\"Unguarded dst copy\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.copy_unguarded(src:Slice<u8>,dst:SliceMut<u8>,ip:u32,op:u32,src_len:u32,dst_cap:u32,len:u32)->out:i32{
  if(alu::gt_u<bool>(alu::cast<u64>(src_len),src.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(alu::cast<u64>(dst_cap),dst.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(src_len,ip)[overflow=trap])){
    return i32(-1);
  }
  for i:u32 in u32(0)..len{
    let si:u32=alu::add<u32>(ip,i)[overflow=trap];
    let di:u32=alu::add<u32>(op,i)[overflow=trap];
    let b:u8=src[si]:u8;
    set dst[di]=b;
  }
  return i32(0);
}
",
        );
        assert!(!has_proved_static_slice_bounds(&unguarded));

        let off_by_one = parse_fn(
            "\
@epoch(1)
@intent(\"Off by one guarded copy\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.copy_off_by_one(src:Slice<u8>,dst:SliceMut<u8>,ip:u32,op:u32,src_len:u32,dst_cap:u32,len:u32)->out:i32{
  if(alu::gt_u<bool>(alu::cast<u64>(src_len),src.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(alu::cast<u64>(dst_cap),dst.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(src_len,ip)[overflow=trap])){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(dst_cap,op)[overflow=trap])){
    return i32(-1);
  }
  for i:u32 in u32(0)..len{
    let si:u32=alu::add<u32>(ip,i)[overflow=trap];
    let di:u32=alu::add<u32>(op,i)[overflow=trap];
    let di1:u32=alu::add<u32>(di,u32(1))[overflow=trap];
    let b:u8=src[si]:u8;
    set dst[di1]=b;
  }
  return i32(0);
}
",
        );
        assert!(!has_proved_static_slice_bounds(&off_by_one));

        let wrap_sub = parse_fn(
            "\
@epoch(1)
@intent(\"Wrapping sub guard must not prove bounds\")
@provenance(human,1,t)
@effects(mem.arg_mut)
@fp(strict)
fn codec.copy_wrap_sub(src:Slice<u8>,dst:SliceMut<u8>,ip:u32,op:u32,src_len:u32,dst_cap:u32,len:u32)->out:i32{
  if(alu::gt_u<bool>(alu::cast<u64>(src_len),src.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(alu::cast<u64>(dst_cap),dst.len)){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(src_len,ip)[overflow=wrap])){
    return i32(-1);
  }
  if(alu::gt_u<bool>(len,alu::sub<u32>(dst_cap,op)[overflow=wrap])){
    return i32(-1);
  }
  for i:u32 in u32(0)..len{
    let si:u32=alu::add<u32>(ip,i)[overflow=trap];
    let di:u32=alu::add<u32>(op,i)[overflow=trap];
    let b:u8=src[si]:u8;
    set dst[di]=b;
  }
  return i32(0);
}
",
        );
        assert!(!has_proved_static_slice_bounds(&wrap_sub));
    }
}
