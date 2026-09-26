// SPDX-License-Identifier: Apache-2.0
//! Страж второй половины различителя pre-auth фрагмента.
//!
//! После `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` маркер `PREAUTH_FRAG_MARKER`
//! переехал с `0xFF` на `0x0A`, потому что бит 7 первого байта принадлежит
//! IFAC-обёртке и она его не возвращает. Цена переезда: маркер перестал быть
//! структурно невозможным `flags`-байтом — `PacketFlags::pack` биективно
//! накрывает все 128 значений `0x00..0x7F`, свободных среди них нет. Поэтому
//! различитель стал двойным: маркер И нулевые старшие байты `seq`/`total`
//! (`preauth_frag::header_high_bytes_are_free`).
//!
//! **Этот файл сторожит вторую половину.** Она держится не на договорённости,
//! а на клампах приёмника (`MAX_FRAGMENTS` = 64, `SeqOutOfRange`,
//! `TooManyFragments`): пока они стоят, оба значения влезают в младший байт, и
//! занять старший снаружи нельзя. Ослабнет любой из клампов — покраснеет
//! соответствующая половина, и это сигнал, что различитель `try_parse_packet`
//! начал пропускать чужое.
//!
//! Первым прогоном эти же руки служили прибором выбора ветки лечения:
//! пред-регистрация читала «все нули ⇒ место есть ⇒ идём веткой C, не трогая
//! IFAC». Обе руки были зелёными, ветка выбрана.
//!
//! Обе руки несут счётчик рассмотренного: ноль проверенных фрагментов обязан
//! читаться как «прибор не работал», а не как «нарушений нет».

use min_transport::preauth_frag::{
    FragError, PreauthFragmenter, PreauthReassembler, HEADER_SIZE, HS_ID_LEN, MAX_FRAGMENTS,
};

/// Смещения старших байтов `seq` и `total` внутри фрагмента.
const SEQ_HI: usize = HS_ID_LEN;
const TOTAL_HI: usize = HS_ID_LEN + 2;

/// Производящая половина: ни один ВЫПУЩЕННЫЙ фрагмент не ставит старшие байты.
///
/// Перебор идёт по числу фрагментов от 1 до `MAX_FRAGMENTS` включительно —
/// то есть по всему легальному диапазону, а не по паре примеров.
#[test]
fn every_emitted_fragment_leaves_both_header_high_bytes_zero() {
    let fragmenter = PreauthFragmenter::new(64);
    let payload_size = fragmenter.payload_size();
    let hs_id = [0xABu8; HS_ID_LEN];

    let mut examined = 0usize;
    let mut nonzero = Vec::new();

    for num_fragments in 1..=MAX_FRAGMENTS as usize {
        // Ровно `num_fragments` фрагментов: последний непуст.
        let payload = vec![0x5Au8; (num_fragments - 1) * payload_size + 1];
        let fragments = fragmenter.fragment(hs_id, &payload);
        assert_eq!(
            fragments.len(),
            num_fragments,
            "сцена собрана неверно: ждали {num_fragments} фрагментов"
        );

        for (seq, frag) in fragments.iter().enumerate() {
            examined += 1;
            if frag[SEQ_HI] != 0 || frag[TOTAL_HI] != 0 {
                nonzero.push((num_fragments, seq, frag[SEQ_HI], frag[TOTAL_HI]));
            }
        }
    }

    // Справка об исполнении: сумма 1+2+…+64. Без неё «нарушений нет»
    // неотличимо от «цикл не крутился».
    let expected = MAX_FRAGMENTS as usize * (MAX_FRAGMENTS as usize + 1) / 2;
    assert_eq!(
        examined, expected,
        "рассмотрено {examined} фрагментов вместо {expected} — прибор не прошёл весь диапазон"
    );
    assert!(
        nonzero.is_empty(),
        "старшие байты заголовка заняты у {} фрагментов из {examined}: {nonzero:?}",
        nonzero.len()
    );
}

/// Приёмная половина: ненулевой старший байт не может дойти до буфера ни при
/// каком входе, потому что подразумевает `seq` либо `total` ≥ 256 > 64.
///
/// Это и делает место свободным **структурно**: его нельзя занять снаружи,
/// пока стоят клампы `TooManyFragments` и `SeqOutOfRange`.
#[test]
fn receiver_rejects_every_fragment_that_uses_the_header_high_bytes() {
    let hs_id = [0x11u8; HS_ID_LEN];

    let mut examined = 0usize;
    let mut accepted = Vec::new();

    // Перебор старшего байта целиком: 1..=255 для каждой из двух позиций.
    for hi in 1..=u8::MAX {
        for pos in [SEQ_HI, TOTAL_HI] {
            let mut frag = vec![0u8; HEADER_SIZE + 4];
            frag[..HS_ID_LEN].copy_from_slice(&hs_id);
            // Валидная база: seq = 0, total = 1 — сама по себе принимается.
            frag[HS_ID_LEN + 1] = 0;
            frag[HS_ID_LEN + 3] = 1;
            frag[pos] = hi;

            let mut reassembler = PreauthReassembler::new();
            examined += 1;
            match reassembler.receive_fragment(&frag) {
                Err(FragError::TooManyFragments { .. }) | Err(FragError::SeqOutOfRange { .. }) => {}
                other => accepted.push((pos, hi, format!("{other:?}"))),
            }
        }
    }

    assert_eq!(
        examined,
        255 * 2,
        "рассмотрено {examined} входов вместо 510 — перебор неполон"
    );
    assert!(
        accepted.is_empty(),
        "приёмник пропустил {} входов из {examined} с занятым старшим байтом: {accepted:?}",
        accepted.len()
    );

    // Положительный контроль: прибор умеет и принимать, иначе «всё отвергнуто»
    // означало бы сломанный вход, а не сторожащие клампы.
    let mut control = PreauthReassembler::new();
    let mut ok = vec![0u8; HEADER_SIZE + 4];
    ok[..HS_ID_LEN].copy_from_slice(&hs_id);
    ok[HS_ID_LEN + 3] = 1;
    assert!(
        matches!(control.receive_fragment(&ok), Ok(Some(_))),
        "контроль не собрался — сцена неверна, отрицательный результат ничего не значит"
    );
}
