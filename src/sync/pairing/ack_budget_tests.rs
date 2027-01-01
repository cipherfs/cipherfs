//! The ACK preparation allowance is finite and never renews on progress.
use super::*;
use prost::Message;
use std::cell::Cell;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn encoded_ack() -> Result<Vec<u8>> {
    let body = codec::acknowledgement(true).encode_to_vec();
    let length = u32::try_from(body.len())
        .map_err(|_| Error::Corrupted("Invalid test ACK length".into()))?;
    let mut bytes = length.to_be_bytes().to_vec();
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

// Only a tiny local fixture decoder; the production receive/codec are not used.
async fn read_fixture_ack(mut reader: DuplexStream) -> Result<bool> {
    let mut length = [0; 4];
    reader.read_exact(&mut length).await?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| Error::Corrupted("Invalid test ACK length".into()))?;
    if length > 64 {
        return Err(Error::Corrupted("Invalid test ACK length".into()));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    let frame = pb::PairFrame::decode(body.as_slice())
        .map_err(|_| Error::Corrupted("Invalid test ACK frame".into()))?;
    codec::accepted(frame)
}

#[tokio::test]
async fn ack_remote_preparation_can_outlast_the_handshake_timeout() -> TestResult {
    assert_eq!(TIMEOUT, Duration::from_secs(60));
    assert_eq!(ACK_PREPARATION_TIMEOUT, Duration::from_secs(480));
    let remote_preparation = Duration::from_millis(60);
    let (mut writer, reader) = tokio::io::duplex(64);
    let started = std::time::Instant::now();
    let acknowledgement = encoded_ack()?;
    let sending = async {
        tokio::time::sleep(remote_preparation).await;
        writer.write_all(&acknowledgement).await?;
        Ok::<(), std::io::Error>(())
    };
    let receiving = ack_timeout(Duration::from_millis(500), read_fixture_ack(reader));
    let (sent, received) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(sending, receiving)
    })
    .await?;
    sent?;
    assert!(received?);
    assert!(started.elapsed() >= remote_preparation);
    Ok(())
}

#[tokio::test]
async fn ack_silence_and_partial_progress_cannot_renew_the_absolute_wait() -> TestResult {
    let (writer, reader) = tokio::io::duplex(64);
    let silent = ack_timeout(Duration::from_millis(30), read_fixture_ack(reader)).await;
    assert!(matches!(silent, Err(Error::NetworkError(ref error)) if error == "Pairing timed out"));
    drop(writer);

    let (mut writer, reader) = tokio::io::duplex(64);
    let mut bytes = 64u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0; 64]);
    // Establish actual partial-frame IO before the timer; progress must not
    // depend on obtaining two scheduling slots inside the short deadline.
    writer.write_all(&bytes[..2]).await?;
    let progress = Cell::new(2usize);
    let sending = async {
        // Continue after the two bytes already written, without duplicating them.
        for byte in bytes.into_iter().skip(2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if writer.write_all(&[byte]).await.is_err() {
                return;
            }
            progress.set(progress.get() + 1);
        }
    };
    let receiving = ack_timeout(Duration::from_millis(150), read_fixture_ack(reader));
    let (_, result) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(sending, receiving)
    })
    .await?;
    assert!(progress.get() > 1);
    assert!(matches!(result, Err(Error::NetworkError(ref error)) if error == "Pairing timed out"));
    Ok(())
}

#[tokio::test]
async fn cancelling_ack_wait_releases_only_its_partial_reader() -> TestResult {
    let (mut writer, reader) = tokio::io::duplex(8);
    writer.write_all(&[0, 0]).await?;
    let mut wait = Box::pin(ack_timeout(
        Duration::from_secs(5),
        read_fixture_ack(reader),
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), wait.as_mut())
            .await
            .is_err()
    );
    drop(wait);
    // No Core worker is launched here: this asserts only receive-future cleanup.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), writer.write_all(&[0; 64]))
            .await?
            .is_err()
    );
    Ok(())
}
