//! Reading request bodies within bounds, and sending large answers.

use crate::error::{Error, Result};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use bytes::{Bytes, BytesMut};
use flectar_mail_sync_proto::ErrorCode;
use futures_util::{Stream, StreamExt};
use http_body::{Frame, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// Bodies must keep up this many bytes per second...
const MIN_RATE: u64 = 16 * 1024;
/// ...after this long.
const GRACE: Duration = Duration::from_secs(15);
const CHUNK: usize = 64 * 1024;

pub fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

pub fn length_required() -> Error {
    Error::new(
        StatusCode::LENGTH_REQUIRED,
        ErrorCode::BadRequest,
        "Content-Length is required",
    )
}

/// Read a whole body of at most `limit` bytes that keeps up the least rate.
pub async fn read(headers: &HeaderMap, body: Body, limit: usize) -> Result<Bytes> {
    let too_large = || Error::too_large("the request body is too large");
    let announced = content_length(headers);
    if announced.is_some_and(|length| length > limit as u64) {
        return Err(too_large());
    }
    let started = tokio::time::Instant::now();
    let mut stream = body.into_data_stream();
    let mut first: Option<Bytes> = None;
    let mut buffer = BytesMut::new();
    let mut received = 0;
    loop {
        let deadline = started + GRACE + Duration::from_secs(received as u64 / MIN_RATE);
        let Some(chunk) = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| Error::timeout())?
        else {
            break;
        };
        let chunk = chunk.map_err(|_| Error::bad_request("the request body broke off"))?;
        received += chunk.len();
        if received > limit {
            return Err(too_large());
        }
        // Most bodies come in one piece, which needs no copy.
        match first.take() {
            None if buffer.is_empty() => first = Some(chunk),
            None => buffer.extend_from_slice(&chunk),
            Some(earlier) => {
                buffer.reserve(announced.map_or(received, |length| length as usize));
                buffer.extend_from_slice(&earlier);
                buffer.extend_from_slice(&chunk);
            }
        }
    }
    Ok(first.unwrap_or_else(|| buffer.freeze()))
}

/// A body of known length that breaks off when the client reads too slowly.
/// `G` is what it holds until it is sent, such as the request's slots.
struct Paced<S, G> {
    source: S,
    left: u64,
    sent: u64,
    started: Instant,
    _guards: G,
}

impl<S, G> http_body::Body for Paced<S, G>
where
    S: Stream<Item = std::io::Result<Bytes>> + Unpin,
    G: Unpin,
{
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let late = self.started.elapsed().saturating_sub(GRACE);
        if self.sent < late.as_secs() * MIN_RATE {
            return Poll::Ready(Some(Err(std::io::ErrorKind::TimedOut.into())));
        }
        match std::task::ready!(self.source.poll_next_unpin(cx)) {
            Some(Ok(mut chunk)) => {
                chunk.truncate(usize::try_from(self.left).unwrap_or(usize::MAX));
                self.left -= chunk.len() as u64;
                self.sent += chunk.len() as u64;
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Some(Err(error)) => Poll::Ready(Some(Err(error))),
            None => Poll::Ready(Some(Err(std::io::ErrorKind::UnexpectedEof.into()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

pub fn paced(
    source: impl Stream<Item = std::io::Result<Bytes>> + Send + Unpin + 'static,
    length: u64,
    guards: impl Send + Unpin + 'static,
) -> Body {
    Body::new(Paced {
        source,
        left: length,
        sent: 0,
        started: Instant::now(),
        _guards: guards,
    })
}

/// A page already in memory, sent in pieces.
pub fn page(data: Vec<u8>, guards: impl Send + Unpin + 'static) -> Body {
    let length = data.len() as u64;
    let mut data = Bytes::from(data);
    let chunks = std::iter::from_fn(move || {
        (!data.is_empty()).then(|| Ok(data.split_to(data.len().min(CHUNK))))
    });
    paced(futures_util::stream::iter(chunks), length, guards)
}
