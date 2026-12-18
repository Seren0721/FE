//! Pure-Rust JVM Generic Signature parser (`dalvik.annotation.Signature`).
//!
//! Converts DEX generic signature strings into idiomatic Java declarations:
//! - Field signatures: `Ljava/util/Map<Ljava/lang/String;Ljava/util/List<Lcom/foo/Order;>;>;`
//!   -> `Map<String, List<Order>>`
//! - Class signatures: `<T:Ljava/lang/Object;>Lcom/base/Repo<TT;>;Ljava/io/Serializable;`
//!   -> type params `<T>`, superclass `Repo<T>`, interfaces `["Serializable"]`
//! - Method signatures: `<R:Ljava/lang/Object;>(Ljava/util/List<TR;>;I)TR;`
//!   -> type params `<R>`, params `["List<R>", "int"]`, return type `"R"`

use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct ParsedClassSignature {
    pub type_params: Option<String>,
    pub super_class: Option<String>,
    pub interfaces: Vec<String>,
    pub imports: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedMethodSignature {
    pub type_params: Option<String>,
    pub param_types: Vec<String>,
    pub return_type: String,
    pub imports: BTreeSet<String>,
}

pub fn parse_field_signature(sig: &str) -> Option<(String, BTreeSet<String>)> {
    let mut p = SigParser::new(sig);
    let ty = p.parse_type()?;
    Some((ty, p.imports))
}

pub fn parse_class_signature(sig: &str) -> Option<ParsedClassSignature> {
    let mut p = SigParser::new(sig);
    let type_params = p.parse_formal_type_params();
    let super_class = p.parse_type();
    let mut interfaces = Vec::new();
    while !p.is_eof() {
        let before = p.pos;
        if let Some(iface) = p.parse_type() {
            interfaces.push(iface);
        }
        if p.pos == before {
            break;
        }
    }
    if type_params.is_none() && super_class.is_none() && interfaces.is_empty() {
        return None;
    }
    Some(ParsedClassSignature {
        type_params,
        super_class,
        interfaces,
        imports: p.imports,
    })
}

pub fn parse_method_signature(sig: &str) -> Option<ParsedMethodSignature> {
    let mut p = SigParser::new(sig);
    let type_params = p.parse_formal_type_params();
    if !p.eat('(') {
        return None;
    }
    let mut param_types = Vec::new();
    while !p.is_eof() && p.peek() != Some(')') {
        let before = p.pos;
        if let Some(pt) = p.parse_type() {
            param_types.push(pt);
        }
        if p.pos == before {
            return None;
        }
    }
    if !p.eat(')') {
        return None;
    }
    let return_type = p.parse_type()?;
    Some(ParsedMethodSignature {
        type_params,
        param_types,
        return_type,
        imports: p.imports,
    })
}

struct SigParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    imports: BTreeSet<String>,
}

impl<'a> SigParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            imports: BTreeSet::new(),
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<char> {
        self.bytes.get(self.pos).map(|&b| b as char)
    }

    fn eat(&mut self, expected: char) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn read_until(&mut self, stops: &[u8]) -> String {
        let start = self.pos;
        while self.pos < self.bytes.len() && !stops.contains(&self.bytes[self.pos]) {
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned()
    }

    fn parse_formal_type_params(&mut self) -> Option<String> {
        if !self.eat('<') {
            return None;
        }
        let mut params = Vec::new();
        while !self.is_eof() && self.peek() != Some('>') {
            let before = self.pos;
            let name = self.read_until(b":>");
            if name.is_empty() {
                break;
            }
            let mut bounds = Vec::new();
            while self.eat(':') {
                // Empty class bound (`::Ljava/io/Serializable;`) means only interface bound follows
                if self.peek() == Some(':') {
                    continue;
                }
                if let Some(b) = self.parse_type()
                    && b != "Object"
                {
                    bounds.push(b);
                }
            }
            if bounds.is_empty() {
                params.push(name);
            } else {
                params.push(format!("{name} extends {}", bounds.join(" & ")));
            }
            if self.pos == before {
                break;
            }
        }
        let _ = self.eat('>');
        if params.is_empty() {
            None
        } else {
            Some(format!("<{}>", params.join(", ")))
        }
    }

    fn parse_type(&mut self) -> Option<String> {
        let c = self.peek()?;
        match c {
            'V' => {
                self.pos += 1;
                Some("void".into())
            }
            'Z' => {
                self.pos += 1;
                Some("boolean".into())
            }
            'B' => {
                self.pos += 1;
                Some("byte".into())
            }
            'S' => {
                self.pos += 1;
                Some("short".into())
            }
            'C' => {
                self.pos += 1;
                Some("char".into())
            }
            'I' => {
                self.pos += 1;
                Some("int".into())
            }
            'J' => {
                self.pos += 1;
                Some("long".into())
            }
            'F' => {
                self.pos += 1;
                Some("float".into())
            }
            'D' => {
                self.pos += 1;
                Some("double".into())
            }
            '[' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                Some(format!("{inner}[]"))
            }
            'T' => {
                self.pos += 1;
                let tvar = self.read_until(b";");
                let _ = self.eat(';');
                Some(tvar)
            }
            'L' => self.parse_class_type(),
            _ => None,
        }
    }

    fn parse_class_type(&mut self) -> Option<String> {
        if !self.eat('L') {
            return None;
        }
        let raw_name = self.read_until(b"<;.");
        let dotted = raw_name.replace('/', ".");
        if dotted.contains('.') && !dotted.starts_with("java.lang.") && !dotted.contains('$') {
            self.imports.insert(dotted.clone());
        }
        let mut rendered = dotted
            .rsplit('.')
            .next()
            .unwrap_or(&dotted)
            .replace('$', ".");

        if self.peek() == Some('<')
            && let Some(args) = self.parse_type_args()
        {
            rendered.push_str(&args);
        }

        // Inner class suffixes: `.Inner<Arg>`
        while self.eat('.') {
            let inner = self.read_until(b"<;.");
            if !inner.is_empty() {
                rendered.push('.');
                rendered.push_str(&inner);
            }
            if self.peek() == Some('<')
                && let Some(args) = self.parse_type_args()
            {
                rendered.push_str(&args);
            }
        }

        let _ = self.eat(';');
        Some(rendered)
    }

    fn parse_type_args(&mut self) -> Option<String> {
        if !self.eat('<') {
            return None;
        }
        let mut args = Vec::new();
        while !self.is_eof() && self.peek() != Some('>') {
            let before = self.pos;
            match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    args.push("?".into());
                }
                Some('+') => {
                    self.pos += 1;
                    if let Some(t) = self.parse_type() {
                        args.push(format!("? extends {t}"));
                    }
                }
                Some('-') => {
                    self.pos += 1;
                    if let Some(t) = self.parse_type() {
                        args.push(format!("? super {t}"));
                    }
                }
                _ => {
                    if let Some(t) = self.parse_type() {
                        args.push(t);
                    }
                }
            }
            if self.pos == before {
                break;
            }
        }
        let _ = self.eat('>');
        if args.is_empty() {
            None
        } else {
            Some(format!("<{}>", args.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_class_field_and_method_generic_signatures() {
        let (f, imps) = parse_field_signature(
            "Ljava/util/Map<Ljava/lang/String;Ljava/util/List<Lcom/fe/User;>;>;",
        )
        .unwrap();
        assert_eq!(f, "Map<String, List<User>>");
        assert!(imps.contains("java.util.Map"));
        assert!(imps.contains("com.fe.User"));

        let c = parse_class_signature(
            "<T:Ljava/lang/Comparable<TT;>;>Lcom/fe/BaseRepo<TT;>;Ljava/io/Serializable;",
        )
        .unwrap();
        assert_eq!(c.type_params.as_deref(), Some("<T extends Comparable<T>>"));
        assert_eq!(c.super_class.as_deref(), Some("BaseRepo<T>"));
        assert_eq!(c.interfaces, vec!["Serializable"]);

        let m = parse_method_signature(
            "<R:Ljava/lang/Object;>(Ljava/util/List<+TR;>;[B)Ljava/util/Optional<TR;>;",
        )
        .unwrap();
        assert_eq!(m.type_params.as_deref(), Some("<R>"));
        assert_eq!(m.param_types, vec!["List<? extends R>", "byte[]"]);
        assert_eq!(m.return_type, "Optional<R>");
    }
}
