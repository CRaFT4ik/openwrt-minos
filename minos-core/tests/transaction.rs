#![cfg(target_os = "linux")]
use minos_core::{
    firewall::{Controller, Error, Receipt, Scope},
    transit,
};

struct NoCall;
impl Controller for NoCall {
    fn check(&mut self, _: &str) -> Result<(), Error> {
        panic!("unchecked batch")
    }
    fn commit(&mut self, _: &str) -> Result<Vec<u8>, Error> {
        panic!("unchecked commit")
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        panic!("unchecked readback")
    }
}

#[test]
fn forged_batch_rejected_before_first_tool() {
    let mut plan = transit::compile(&Default::default(), &Default::default()).unwrap();
    plan.nft_batch.push_str("delete table inet unrelated\n");
    assert!(matches!(
        Receipt::install(
            &plan,
            Scope {
                boot: [1; 16],
                generation: 1
            },
            &mut NoCall
        ),
        Err(Error::Invalid)
    ));
}
