//! A deliberately small JVM class-file writer for Android component declarations.
//! Rust supplies all native callbacks. No JVM code reads a key or interprets a
//! command. The only bytecode is super calls, constructors and loadLibrary.
//! Format: JVMS 4.1 through 4.7.3. D8 validates/translates the result to DEX.
#![forbid(unsafe_code)]
use std::{collections::BTreeMap, path::Path};

fn u16_bytes(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u16::try_from(n).expect("class file limit").to_be_bytes());
}
fn words(out: &mut Vec<u8>, ns: &[usize]) {
    for n in ns {
        u16_bytes(out, *n);
    }
}
#[derive(Default)]
struct Pool {
    items: Vec<Vec<u8>>,
    index: BTreeMap<Vec<u8>, usize>,
}
impl Pool {
    fn intern(&mut self, item: Vec<u8>) -> usize {
        if let Some(id) = self.index.get(&item) {
            return *id;
        }
        self.items.push(item.clone());
        let id = self.items.len();
        self.index.insert(item, id);
        id
    }
    fn utf8(&mut self, s: &str) -> usize {
        // The symbol table is ASCII only, hence standard UTF-8 is also
        // Java modified UTF-8 and no code point requires a surrogate pair.
        assert!(s.is_ascii() && !s.contains('\0'));
        let mut item = vec![1];
        u16_bytes(&mut item, s.len());
        item.extend_from_slice(s.as_bytes());
        self.intern(item)
    }
    fn entry(&mut self, tag: u8, ids: &[usize]) -> usize {
        let mut item = vec![tag];
        words(&mut item, ids);
        self.intern(item)
    }
    fn class(&mut self, name: &str) -> usize {
        let id = self.utf8(name);
        self.entry(7, &[id])
    }
    fn method(&mut self, owner: usize, name: &str, sig: &str) -> usize {
        let n = self.utf8(name);
        let s = self.utf8(sig);
        let t = self.entry(12, &[n, s]);
        self.entry(10, &[owner, t])
    }
}

/// The small set of lifecycle callback descriptors with mandatory super calls.
/// Local indices 0..3 suffice. All values occupy one stack slot.
fn load_arguments(sig: &str) -> Vec<u8> {
    match sig {
        "()V" => vec![0x2a],
        "(Landroid/os/Bundle;)V" | "(Landroid/content/Context;)V" => vec![0x2a, 0x2b],
        "(IILandroid/content/Intent;)V" => vec![0x2a, 0x1b, 0x1c, 0x2d],
        "(I[Ljava/lang/String;[I)V" => vec![0x2a, 0x1b, 0x2c, 0x2d],
        _ => panic!("unhandled super signature {sig}"),
    }
}
pub struct Class {
    pool: Pool,
    name: String,
    this: usize,
    parent: usize,
    access: usize,
    interfaces: Vec<usize>,
    fields: Vec<Vec<u8>>,
    methods: Vec<Vec<u8>>,
    pub symbols: Vec<String>,
}
impl Class {
    pub fn new(name: &str, parent: &str) -> Self {
        let mut pool = Pool::default();
        let name = format!("org/harbor/testnet/{name}");
        let this = pool.class(&name);
        let sup = pool.class(parent);
        let mut class = Self {
            pool,
            name,
            this,
            parent: sup,
            access: 0x31,
            interfaces: vec![],
            fields: vec![],
            methods: vec![],
            symbols: vec![],
        };
        let sig = if parent == "android/view/View" {
            "(Landroid/content/Context;)V"
        } else {
            "()V"
        };
        let mut ops = load_arguments(sig);
        let slots = ops.len();
        class.call_super(&mut ops, "<init>", sig);
        ops.push(0xb1);
        class.code(1, "<init>", sig, slots, slots, ops);
        class
    }
    pub fn implements(mut self, name: &str) -> Self {
        self.interfaces.push(self.pool.class(name));
        self
    }
    pub fn field(mut self, name: &str, sig: &str) -> Self {
        let n = self.pool.utf8(name);
        let s = self.pool.utf8(sig);
        let mut f = vec![];
        // Lifecycle flags are read from both the UI and the render looper.
        words(&mut f, &[0x42, n, s, 0]);
        self.fields.push(f);
        self
    }
    pub fn fields(mut self, fields: &[(&str, &str)]) -> Self {
        for &(name, sig) in fields {
            self = self.field(name, sig);
        }
        self
    }
    pub fn native(mut self, name: &str, sig: &str) -> Self {
        let n = self.pool.utf8(name);
        let s = self.pool.utf8(sig);
        let mut method = vec![];
        // Only ASCII class and method names, with no overloads or underscores.
        assert!(name.chars().all(|x| x.is_ascii_alphanumeric()));
        self.symbols
            .push(format!("Java_{}_{}", self.name.replace('/', "_"), name));
        // public final native, no Code attribute.
        words(&mut method, &[0x111, n, s, 0]);
        self.methods.push(method);
        self
    }
    fn code(
        &mut self,
        flags: usize,
        name: &str,
        sig: &str,
        stack: usize,
        locals: usize,
        ops: Vec<u8>,
    ) {
        let n = self.pool.utf8(name);
        let s = self.pool.utf8(sig);
        let attr = self.pool.utf8("Code");
        let mut method = vec![];
        words(&mut method, &[flags, n, s, 1, attr]);
        let len = u32::try_from(ops.len()).unwrap();
        method.extend_from_slice(&(12 + len).to_be_bytes());
        words(&mut method, &[stack, locals]);
        method.extend_from_slice(&len.to_be_bytes());
        method.extend(ops);
        words(&mut method, &[0, 0]);
        self.methods.push(method);
    }
    fn call_super(&mut self, ops: &mut Vec<u8>, name: &str, sig: &str) {
        ops.push(0xb7);
        u16_bytes(ops, self.pool.method(self.parent, name, sig));
    }
    /// Lifecycle methods require invoking the parent implementation too.
    pub fn lifecycle(mut self, name: &str, sig: &str, callback: &str, super_first: bool) -> Self {
        self = self.native(callback, sig);
        let args = load_arguments(sig);
        let slots = args.len();
        let mut first = args.clone();
        self.call_super(&mut first, name, sig);
        let mut second = args;
        second.push(0xb6);
        u16_bytes(&mut second, self.pool.method(self.this, callback, sig));
        if !super_first {
            std::mem::swap(&mut first, &mut second);
        }
        first.extend(second);
        first.push(0xb1);
        self.code(1, name, sig, slots, slots, first);
        self
    }
    pub fn load_library(mut self) -> Self {
        let name = self.pool.utf8("harbor");
        let literal = self.pool.entry(8, &[name]);
        let sys = self.pool.class("java/lang/System");
        let load = self
            .pool
            .method(sys, "loadLibrary", "(Ljava/lang/String;)V");
        let mut ops = vec![0x13];
        u16_bytes(&mut ops, literal);
        ops.push(0xb8);
        u16_bytes(&mut ops, load);
        ops.push(0xb1);
        self.code(8, "<clinit>", "()V", 1, 0, ops);
        self
    }
    /// A unified APK supplies public subclasses assigned to fixed processes.
    pub fn load_profile_library(mut self) -> Self {
        self.access = 0x21;
        let picker = self.pool.class("org/harbor/testnet/NetworkPicker");
        let load = self.pool.method(picker, "loadProfileLibrary", "()V");
        let mut ops = vec![0xb8];
        u16_bytes(&mut ops, load);
        ops.push(0xb1);
        self.code(8, "<clinit>", "()V", 0, 0, ops);
        self
    }
    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 49];
        u16_bytes(&mut out, self.pool.items.len() + 1);
        for item in &self.pool.items {
            out.extend(item);
        }
        words(
            &mut out,
            &[self.access, self.this, self.parent, self.interfaces.len()],
        );
        words(&mut out, &self.interfaces);
        for entries in [&self.fields, &self.methods] {
            u16_bytes(&mut out, entries.len());
            for e in entries {
                out.extend(e);
            }
        }
        u16_bytes(&mut out, 0);
        out
    }
    pub fn write(&self, dir: &Path) -> std::io::Result<()> {
        let file = dir.join(format!("{}.class", self.name));
        std::fs::create_dir_all(file.parent().unwrap())?;
        std::fs::write(file, self.bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reproducible_and_deduplicated() {
        let c = || {
            Class::new("Schedule", "android/app/job/JobService")
                .load_library()
                .native("onStartJob", "(Landroid/app/job/JobParameters;)Z")
                .native("onStopJob", "(Landroid/app/job/JobParameters;)Z")
        };
        assert_eq!(c().bytes(), c().bytes());
        let mut p = Pool::default();
        let id = p.class("android/view/View");
        assert_eq!(id, p.class("android/view/View"));
        assert_eq!(p.items.len(), 2);
    }
}
