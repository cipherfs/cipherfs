//! New transport tests; no authority is granted by these transfer checks.
use super::*;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn limits() -> Result<TransferLimits> {
    Ok(TransferLimits {
        logical: LogicalArtifactLimits::new(64 * 1024 * 1024)?,
        absolute_timeout: Duration::from_secs(3),
    })
}

#[tokio::test]
async fn physical_parts_preserve_bytes_and_corruption_truncation_kind_or_trailing_data_fail()
-> TestResult {
    let original = vec![0x59; PART_SIZE_BYTES * 3 + 17];
    let mut encoded = Vec::new();
    send(
        &mut encoded,
        ArtifactKind::AuthorityProof,
        &original,
        limits()?,
    )
    .await?;
    assert_eq!(
        receive(
            &mut encoded.as_slice(),
            ArtifactKind::AuthorityProof,
            limits()?
        )
        .await?,
        original
    );
    assert!(
        receive(
            &mut encoded.as_slice(),
            ArtifactKind::PairApproval,
            limits()?
        )
        .await
        .is_err()
    );
    let mut removed_kind = encoded.clone();
    removed_kind[8] = 3;
    assert!(
        receive(
            &mut removed_kind.as_slice(),
            ArtifactKind::AuthorityProof,
            limits()?
        )
        .await
        .is_err()
    );
    let mut corrupted = encoded.clone();
    let end = corrupted.last_mut().ok_or("empty encoded artifact")?;
    *end ^= 1;
    assert!(
        receive(
            &mut corrupted.as_slice(),
            ArtifactKind::AuthorityProof,
            limits()?
        )
        .await
        .is_err()
    );
    assert!(
        receive(
            &mut &encoded[..encoded.len() - 1],
            ArtifactKind::AuthorityProof,
            limits()?
        )
        .await
        .is_err()
    );
    encoded.push(0);
    assert!(
        receive(
            &mut encoded.as_slice(),
            ArtifactKind::AuthorityProof,
            limits()?
        )
        .await
        .is_err()
    );
    assert!(
        u64::try_from(PART_SIZE_BYTES + PART_DESCRIPTOR_SIZE_BYTES)?
            <= crate::sync::MAX_OBJECT_SIZE_BYTES
    );
    Ok(())
}

#[tokio::test]
async fn advertised_budget_count_or_future_format_fails_without_reading_a_part() -> TestResult {
    let mut encoded = Vec::new();
    send(
        &mut encoded,
        ArtifactKind::AuthorityProof,
        b"a small carrier",
        limits()?,
    )
    .await?;
    for header_change in [0, 1, 2, 3] {
        let mut header = encoded[..57].to_vec();
        match header_change {
            0 => header[9..17].copy_from_slice(&u64::MAX.to_be_bytes()),
            1 => header[17..21].copy_from_slice(&u32::MAX.to_be_bytes()),
            2 => header[7] = b'2',
            3 => header[21..25].copy_from_slice(&u32::MAX.to_be_bytes()),
            _ => return Err("invalid test case".into()),
        }
        assert!(matches!(
            receive(
                &mut header.as_slice(),
                ArtifactKind::AuthorityProof,
                limits()?
            )
            .await,
            Err(Error::Corrupted(_))
        ));
    }
    let mut encoded = Vec::new();
    let oversized = vec![7; 33 * 1024 * 1024];
    send(
        &mut encoded,
        ArtifactKind::AuthorityProof,
        &oversized,
        limits()?,
    )
    .await?;
    let default = TransferLimits {
        logical: LogicalArtifactLimits::default(),
        absolute_timeout: Duration::from_secs(3),
    };
    assert!(matches!(
        receive(
            &mut encoded.as_slice(),
            ArtifactKind::AuthorityProof,
            default
        )
        .await,
        Err(Error::Corrupted(_))
    ));
    Ok(())
}

#[tokio::test]
async fn idle_and_absolute_deadlines_are_independent_and_drop_releases_partial_reader() -> TestResult
{
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer.write_all(b"C").await?;
    let read = receive(&mut reader, ArtifactKind::AuthorityProof, limits()?);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), read).await?,
        Err(Error::NetworkError(_))
    ));
    drop(reader);
    assert!(writer.write_all(&[0; 128]).await.is_err());

    let (mut writer, mut reader) = tokio::io::duplex(64);
    let short = TransferLimits {
        absolute_timeout: Duration::from_millis(250),
        ..limits()?
    };
    let feeding = async {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        for _ in 0..100 {
            tick.tick().await;
            writer.write_all(b"C").await?;
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::pin!(feeding);
    let read = receive(&mut reader, ArtifactKind::AuthorityProof, short);
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => assert!(matches!(result, Err(Error::NetworkError(ref text)) if text.contains("absolute"))),
        result = &mut feeding => return Err(format!("producer stopped before deadline: {result:?}").into()),
    }
    Ok(())
}

// Pairing approval waits for local post-consent preparation within its original
// absolute limit. These tests never opt ordinary artifact reads into that wait.
#[tokio::test]
async fn pairing_approval_preparation_can_outlast_idle_before_first_byte() -> TestResult {
    let original = b"unchanged authenticated approval bytes";
    let transfer = TransferLimits {
        absolute_timeout: Duration::from_secs(5),
        ..limits()?
    };
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let feeding = async {
        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_millis(200)).await;
        send(&mut writer, ArtifactKind::PairApproval, original, transfer).await?;
        writer.shutdown().await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let receiving = receive_pair_approval(&mut reader, transfer);
    let (sent, received) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(feeding, receiving)
    })
    .await?;
    sent?;
    assert_eq!(received?, original);
    Ok(())
}

#[tokio::test]
async fn pairing_approval_first_byte_activates_original_idle_limit() -> TestResult {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer.write_all(b"C").await?;
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        receive_pair_approval(&mut reader, limits()?),
    )
    .await?;
    assert!(
        matches!(result, Err(Error::NetworkError(ref text)) if text == "Peer artifact made no progress")
    );
    Ok(())
}

#[tokio::test]
async fn pairing_approval_no_first_byte_still_expires_on_original_absolute_limit() -> TestResult {
    let (_writer, mut reader) = tokio::io::duplex(64);
    let transfer = TransferLimits {
        absolute_timeout: Duration::from_millis(200),
        ..limits()?
    };
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        receive_pair_approval(&mut reader, transfer),
    )
    .await?;
    assert!(
        matches!(result, Err(Error::NetworkError(ref text)) if text == "Peer artifact absolute deadline expired")
    );
    Ok(())
}

#[tokio::test]
async fn pairing_approval_first_byte_never_renews_the_absolute_budget() -> TestResult {
    let transfer = TransferLimits {
        absolute_timeout: Duration::from_millis(250),
        ..limits()?
    };
    let mut encoded = Vec::new();
    send(
        &mut encoded,
        ArtifactKind::PairApproval,
        b"approved",
        limits()?,
    )
    .await?;
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let feeding = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        writer.write_all(&encoded[..1]).await?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        writer.write_all(&encoded[1..]).await?;
        writer.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    let receiving = receive_pair_approval(&mut reader, transfer);
    let (sent, received) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(feeding, receiving)
    })
    .await?;
    sent?;
    assert!(
        matches!(received, Err(Error::NetworkError(ref text)) if text == "Peer artifact absolute deadline expired")
    );
    Ok(())
}

#[tokio::test]
async fn ordinary_receive_still_applies_idle_before_approval_first_byte() -> TestResult {
    let (_writer, mut reader) = tokio::io::duplex(64);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        receive(&mut reader, ArtifactKind::PairApproval, limits()?),
    )
    .await?;
    assert!(
        matches!(result, Err(Error::NetworkError(ref text)) if text == "Peer artifact made no progress")
    );
    Ok(())
}

#[tokio::test]
async fn pairing_preparation_wait_does_not_accept_wrong_kind_or_truncated_or_extra_bytes()
-> TestResult {
    let mut encoded = Vec::new();
    send(
        &mut encoded,
        ArtifactKind::AuthorityProof,
        b"wrong kind",
        limits()?,
    )
    .await?;
    assert!(matches!(
        receive_pair_approval(&mut encoded.as_slice(), limits()?).await,
        Err(Error::Corrupted(_))
    ));
    encoded.clear();
    send(
        &mut encoded,
        ArtifactKind::PairApproval,
        b"approved",
        limits()?,
    )
    .await?;
    assert!(matches!(
        receive_pair_approval(&mut &encoded[..encoded.len() - 1], limits()?).await,
        Err(Error::NetworkError(_))
    ));
    encoded.push(0);
    assert!(matches!(
        receive_pair_approval(&mut encoded.as_slice(), limits()?).await,
        Err(Error::Corrupted(_))
    ));
    assert!(matches!(
        receive_pair_approval(&mut &b""[..], limits()?).await,
        Err(Error::NetworkError(ref text)) if text == "Peer artifact is incomplete"
    ));
    Ok(())
}

#[tokio::test]
async fn pairing_preparation_and_partial_header_cancellation_release_the_reader() -> TestResult {
    for first_byte in [false, true] {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        if first_byte {
            writer.write_all(b"C").await?;
        }
        assert!(
            tokio::time::timeout(
                Duration::from_millis(25),
                receive_pair_approval(&mut reader, limits()?),
            )
            .await
            .is_err()
        );
        drop(reader);
        assert!(writer.write_all(&[0; 128]).await.is_err());
    }
    Ok(())
}
