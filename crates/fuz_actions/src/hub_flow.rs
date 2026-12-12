//! The flow pieces a verb over one of `fuz_realtime`'s registries shares,
//! whatever the registry holds: the caller's actor and socket, the answer to
//! a request cancelled between its reserve and its admit, and a batch's
//! admitted answers put back at their places in the batch.
//!
//! What a registry's verbs say about their own refusals (`room_not_found`,
//! the words of an authorizer's bug) stays with them.

use fuz_auth::RequestActorContext;
use fuz_http::JsonrpcError;
use fuz_realtime::ConnectionId;

use crate::action_context::ActionContext;

/// The caller's actor and socket. The dispatcher resolved the actor (the
/// verbs require one) and refuses socket-only verbs over HTTP, so both are
/// there; the refusals are defense, a missing socket answered as `method`
/// not found. The TS twin's `require_connection` is the socket half; its
/// verbs read the actor from their context themselves.
pub fn require_caller<'c>(
    ctx: &'c ActionContext<'_>,
    method: &str,
) -> Result<(&'c RequestActorContext, ConnectionId), JsonrpcError> {
    let auth = ctx.auth.require_actor()?;
    let connection_id = ctx
        .connection_id
        .ok_or_else(|| fuz_http::method_not_found(method))?;
    Ok((auth, connection_id))
}

/// The answer to a request cancelled (or whose socket closed) before its
/// admit.
pub fn request_cancelled() -> JsonrpcError {
    fuz_http::request_cancelled("request cancelled")
}

/// Admit a batch's allowed entries in one call and answer each at its place
/// in the batch: `entries` holds one per place, `None` where the authorizer
/// denied it, and `admit` answers the allowed ones in order, `None` for one
/// it left out. Every denied place answers `None`. The entries `admit` never
/// sees are dropped before it runs.
///
/// # Errors
///
/// `admit`'s own, as it is.
pub fn admit_in_place<A, O, E>(
    entries: impl IntoIterator<Item = Option<A>>,
    admit: impl FnOnce(Vec<A>) -> Result<Vec<Option<O>>, E>,
) -> Result<Vec<Option<O>>, E> {
    let mut places: Vec<usize> = Vec::new();
    let mut allowed: Vec<A> = Vec::new();
    let mut len = 0;
    for (place, entry) in entries.into_iter().enumerate() {
        len = place + 1;
        if let Some(entry) = entry {
            places.push(place);
            allowed.push(entry);
        }
    }
    let admitted = admit(allowed)?;
    let mut answers: Vec<Option<O>> = (0..len).map(|_| None).collect();
    for (place, answer) in places.into_iter().zip(admitted) {
        if let Some(slot) = answers.get_mut(place) {
            *slot = answer;
        }
    }
    Ok(answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admitted_answers_land_at_their_places() {
        let entries = [Some('a'), None, Some('b'), None, Some('c')];
        let answers = admit_in_place(entries, |allowed| {
            assert_eq!(allowed, ['a', 'b', 'c']);
            Ok::<_, ()>(vec![Some(1), None, Some(3)])
        });
        assert_eq!(answers, Ok(vec![Some(1), None, None, None, Some(3)]));
    }

    #[test]
    fn an_empty_or_all_denied_batch_admits_nothing() {
        let none: [Option<char>; 0] = [];
        assert_eq!(
            admit_in_place(none, |allowed| Ok::<_, ()>(vec![Some(allowed.len())])),
            Ok(vec![])
        );
        assert_eq!(
            admit_in_place([None::<char>, None], |allowed| {
                assert!(allowed.is_empty());
                Ok::<_, ()>(Vec::<Option<u8>>::new())
            }),
            Ok(vec![None, None])
        );
    }

    #[test]
    fn the_admits_refusal_is_answered() {
        assert_eq!(
            admit_in_place([Some(1)], |_| Err::<Vec<Option<u8>>, _>("limit")),
            Err("limit")
        );
    }
}
