use anyhow::Result;
use danu_macro::platform_async_trait;

use crate::{
    add_translator, add_translator_o_ti,
    broker::{Broker, Message, SubsystemHandler, Translate},
};

pub struct BrokerLatest<M: Message + 'static> {
    pub last: Option<M>,
}

impl<M: Message + 'static> BrokerLatest<M> {
    #[allow(unreachable_patterns)]
    #[allow(clippy::new_ret_no_self)]
    pub async fn new<I: Message + 'static>(
        broker: &mut Broker<I, M>,
    ) -> anyhow::Result<Broker<(), M>> {
        let mut handler = Broker::new_with_handler(Box::new(Self { last: None }))
            .await?
            .0;
        add_translator_o_ti!(broker, handler, HandlerLatest::Original);
        let mut out = Broker::new();
        add_translator!(handler, o_to, out);
        add_translator!(out, i_ti, handler, _ => HandlerLatest::Fire);
        Ok(out)
    }
}

#[derive(Debug, Clone)]
enum HandlerLatest<I: Message + 'static> {
    Original(I),
    Fire,
}

#[platform_async_trait()]
impl<M: Message + 'static> SubsystemHandler<HandlerLatest<M>, M> for BrokerLatest<M> {
    async fn messages(&mut self, msgs: Vec<HandlerLatest<M>>) -> Vec<M> {
        for msg in msgs {
            match msg {
                HandlerLatest::Original(last) => self.last = Some(last),
                HandlerLatest::Fire => {}
            }
        }
        self.last
            .as_ref()
            .map(|l| vec![l.clone()])
            .unwrap_or(vec![])
    }
}

pub struct BrokerFilterMap {}

impl BrokerFilterMap {
    #[allow(clippy::new_ret_no_self)]
    pub async fn new<I: Message + 'static, O: Message + 'static, M: Message + 'static>(
        broker: &mut Broker<I, O>,
        filter: Translate<O, M>,
    ) -> Result<Broker<(), M>> {
        let out = Broker::new();
        broker.add_translator_o_to(out.clone(), filter).await?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use crate::{broker::Broker, broker_compose::BrokerLatest, start_logging};

    #[tokio::test]
    async fn test_hold() -> anyhow::Result<()> {
        start_logging();
        let mut handler: Broker<u32, u32> = Broker::new();
        let mut latest = BrokerLatest::new(&mut handler).await?;
        let mut tap = latest.get_tap_out().await?.0;
        latest.emit_msg_in(())?;

        // No `last` value has been set yet, so firing must not emit a message.
        // Wait 100ms for a message and assert that none arrives.
        assert!(timeout(Duration::from_millis(100), tap.recv())
            .await
            .is_err());

        handler.emit_msg_out(10)?;
        assert_eq!(tap.recv().await, Some(10));
        latest.emit_msg_in(())?;
        assert_eq!(tap.recv().await, Some(10));

        handler.emit_msg_out(11)?;
        assert_eq!(tap.recv().await, Some(11));
        latest.emit_msg_in(())?;
        assert_eq!(tap.recv().await, Some(11));
        Ok(())
    }
}
