use std::sync::Arc;

use policy::{Authorizer, Engagement, Target};

/// An engagement in force for the whole test run, for tests of the agent loop itself.
pub fn active_engagement() -> Arc<Engagement> {
    Arc::new(Engagement::new(
        "ENG-TEST",
        Authorizer {
            name: "Test Authorizer".to_string(),
            organization: "Test Org".to_string(),
            contact: "test@example.test".to_string(),
            reference: None,
        },
        vec![Target::Host("127.0.0.1".to_string())],
        0,
        i64::MAX / 2,
    ))
}
