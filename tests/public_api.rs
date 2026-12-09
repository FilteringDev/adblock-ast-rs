#[allow(unused_imports)]
use adblock_ast::{
    ast_utils as _, compatibility_tables as _, converter as _, errors as _, generator as _,
    nodes as _, parser as _, tokenizer as _, utils as _, validator as _, version as _,
};

#[test]
fn public_modules_are_importable() {
    assert!(!adblock_ast::VERSION.is_empty());
}
