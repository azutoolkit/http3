require "../spec_helper"

private T0 = Time.instant

private def at(ms) : Time::Instant
  T0 + ms.milliseconds
end

private def send(recovery, number, ms, space = QUIC::Space::Application, size = 1200, ack_eliciting = true)
  packet = QUIC::Recovery::SentPacket.new(number.to_u64, at(ms), size, ack_eliciting, ack_eliciting, [] of QUIC::Recovery::Sent)
  recovery.on_packet_sent(space, packet)
  packet
end

private def ack(recovery, ranges : Array({Int32, Int32}), ms, space = QUIC::Space::Application, next_number = 1000, delay = 0)
  frame = QUIC::Frame::Ack.new(ranges.map { |(a, b)| {a.to_u64, b.to_u64} })
  recovery.on_ack_received(space, frame, delay.milliseconds, next_number.to_u64, at(ms))
end

private def grown(recovery, rounds) : Nil
  number = 0
  rounds.times do |round|
    first = number
    while recovery.room?
      send(recovery, number, round * 100)
      number += 1
    end
    ack(recovery, [{first, number - 1}], round * 100 + 100, next_number: number)
  end
end

describe QUIC::Pacer do
  it "lets a burst go, then spreads packets at the rate" do
    pacer = QUIC::Pacer.new
    rate = 1_200_000.0 # a packet each millisecond
    11.times do
      pacer.next_departure(at(0), rate).should be_nil
      pacer.sent(1200, at(0), rate)
    end
    # timers are no finer than a millisecond
    pacer.sent(1200, at(0), rate)
    (pacer.next_departure(at(0), rate).not_nil! - at(0)).total_milliseconds.should be_close(2, 0.01)
    pacer.next_departure(at(1), rate).should be_nil
  end

  it "does not save up for more than a burst" do
    pacer = QUIC::Pacer.new
    pacer.sent(1200, at(0), 1_200_000.0)
    sent = 0
    until pacer.next_departure(at(60_000), 1_200_000.0)
      pacer.sent(1200, at(60_000), 1_200_000.0)
      sent += 1
    end
    sent.should be <= 12
  end
end

describe QUIC::SlowStart do
  # a round of ten packets that each took *rtt*
  round = ->(slow_start : QUIC::SlowStart, index : Int32, rtt : Time::Span) do
    (0...10).any? { |i| slow_start.sample(rtt, (index * 10 + i).to_u64, (index * 10 + 10).to_u64) }
  end

  it "goes on while the round trip stays the same" do
    slow_start = QUIC::SlowStart.new
    20.times { |i| round.call(slow_start, i, (50 + i % 3).milliseconds).should be_false }
    slow_start.conservative?.should be_false
  end

  it "slows down when the round trip grows, and ends five rounds later" do
    slow_start = QUIC::SlowStart.new
    3.times { |i| round.call(slow_start, i, 50.milliseconds) }
    round.call(slow_start, 3, 60.milliseconds).should be_false
    slow_start.conservative?.should be_true
    (4..7).each { |i| round.call(slow_start, i, 60.milliseconds).should be_false }
    round.call(slow_start, 8, 60.milliseconds).should be_true
  end

  it "speeds up again when the delay was a passing one" do
    slow_start = QUIC::SlowStart.new
    3.times { |i| round.call(slow_start, i, 50.milliseconds) }
    round.call(slow_start, 3, 60.milliseconds)
    round.call(slow_start, 4, 50.milliseconds).should be_false
    slow_start.conservative?.should be_false
  end
end

describe QUIC::Recovery do
  it "does not grow a window that is not used" do
    recovery = QUIC::Recovery.new
    50.times do |i|
      send(recovery, i, i * 100)
      ack(recovery, [{i, i}], i * 100 + 50)
    end
    recovery.congestion_window.should eq(QUIC::Recovery::INITIAL_WINDOW)
  end

  it "grows the window up to its limit" do
    recovery = QUIC::Recovery.new
    grown(recovery, 12)
    recovery.congestion_window.should eq(QUIC::Recovery::MAXIMUM_WINDOW)
  end

  it "forgets what the path taught when the peer is reached over another" do
    recovery = QUIC::Recovery.new
    grown(recovery, 3)
    send(recovery, 500, 1000)
    recovery.reset_path(at(1000)).map(&.number).should eq([500])
    recovery.congestion_window.should eq(QUIC::Recovery::INITIAL_WINDOW)
    recovery.bytes_in_flight.should eq(0)
    recovery.smoothed_rtt.should eq(QUIC::Recovery::INITIAL_RTT)
  end

  it "starts with the initial window and RTT" do
    recovery = QUIC::Recovery.new
    recovery.congestion_window.should eq(12_000)
    recovery.smoothed_rtt.should eq(333.milliseconds)
    recovery.room?.should be_true
  end

  it "takes the first RTT sample as is, then smooths" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    ack(recovery, [{0, 0}], 100)
    recovery.smoothed_rtt.should eq(100.milliseconds)
    recovery.rttvar.should eq(50.milliseconds)
    recovery.min_rtt.should eq(100.milliseconds)

    send(recovery, 1, 100)
    ack(recovery, [{1, 1}], 300)
    recovery.latest_rtt.should eq(200.milliseconds)
    recovery.smoothed_rtt.should eq(112.5.milliseconds)
    recovery.rttvar.should eq(62.5.milliseconds)
  end

  it "subtracts the acknowledgement delay, capped by max_ack_delay, never below min_rtt" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    ack(recovery, [{0, 0}], 100)
    send(recovery, 1, 100)
    ack(recovery, [{1, 1}], 300, delay: 60) # capped at 25: adjusted 175
    recovery.smoothed_rtt.should eq((100 * 0.875 + 175 * 0.125).milliseconds)

    send(recovery, 2, 300)
    before = recovery.smoothed_rtt
    ack(recovery, [{2, 2}], 410, delay: 20) # 110 - 20 would go below min_rtt: 110 is used
    recovery.smoothed_rtt.should eq(before * 0.875 + 110.milliseconds * 0.125)
  end

  it "takes no RTT sample when the largest acknowledged is not new or nothing elicited it" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0, ack_eliciting: false)
    ack(recovery, [{0, 0}], 100)
    recovery.rtt_sample?.should be_false
  end

  it "refuses an acknowledgement of a packet never sent" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    error = expect_raises(QUIC::TransportError) { ack(recovery, [{0, 1}], 10, next_number: 1) }
    error.code.should eq(QUIC::TransportError::Code::PROTOCOL_VIOLATION.value)
  end

  it "returns each packet once, however often it is acknowledged" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    send(recovery, 1, 0)
    acked, _ = ack(recovery, [{0, 1}], 10)
    acked.map(&.number).should eq([0, 1])
    acked, _ = ack(recovery, [{0, 1}], 20)
    acked.should be_empty
    recovery.bytes_in_flight.should eq(0)
  end

  it "deems a packet lost when three later ones were acknowledged" do
    recovery = QUIC::Recovery.new
    5.times { |i| send(recovery, i, i) }
    _, lost = ack(recovery, [{1, 3}], 10)
    lost.map(&.number).should eq([0])
    recovery.bytes_in_flight.should eq(1200)

    _, lost = ack(recovery, [{2, 2}], 11)
    lost.should be_empty
  end

  it "deems a packet lost after 9/8 of the RTT, and arms a timer until then" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    send(recovery, 1, 10)
    _, lost = ack(recovery, [{1, 1}], 110) # RTT 100 ms
    lost.should be_empty

    time, space, loss = recovery.timer(at(110), true).not_nil!
    loss.should be_true
    space.should eq(QUIC::Space::Application)
    time.should eq(at(0) + 112.5.milliseconds)

    recovery.detect_lost(QUIC::Space::Application, at(112)).should be_empty
    recovery.detect_lost(QUIC::Space::Application, at(113)).map(&.number).should eq([0])
  end

  it "grows the window by what is acknowledged in slow start" do
    recovery = QUIC::Recovery.new
    10.times { |i| send(recovery, i, 0) }
    recovery.room?.should be_false
    ack(recovery, [{0, 9}], 50)
    recovery.congestion_window.should eq(24_000)
    recovery.bytes_in_flight.should eq(0)
  end

  it "halves the window once per loss event, and grows slowly after" do
    recovery = QUIC::Recovery.new
    10.times { |i| send(recovery, i, i) }
    ack(recovery, [{3, 3}], 50)
    recovery.congestion_window.should eq(6000 + 600) # 12000 + 1200 acked, halved
    window = recovery.congestion_window
    recovery.slow_start_threshold.should eq(window)

    # more losses among packets sent before the event do not halve it again
    ack(recovery, [{7, 7}], 51)
    recovery.congestion_window.should eq(window)

    # congestion avoidance: about one datagram per window acknowledged
    send(recovery, 10, 60)
    ack(recovery, [{10, 10}], 110)
    recovery.congestion_window.should eq(window + 1200 * 1200 // window)
  end

  it "never goes below two datagrams" do
    recovery = QUIC::Recovery.new
    number = 0
    20.times do |round|
      4.times { send(recovery, number, round * 1000); number += 1 }
      ack(recovery, [{number - 1, number - 1}], round * 1000 + 50, next_number: number)
      send(recovery, number, round * 1000 + 60); number += 1
    end
    recovery.congestion_window.should be >= 2400
  end

  it "collapses the window on persistent congestion" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0)
    ack(recovery, [{0, 0}], 100) # RTT 100 ms: PTO 100 + 200 + 25 = 325 ms, times 3 is 975 ms
    send(recovery, 1, 200)
    send(recovery, 2, 700)
    send(recovery, 3, 1300)
    send(recovery, 4, 1400)
    _, lost = ack(recovery, [{4, 4}], 1500)
    lost.map(&.number).should eq([1, 2, 3])
    recovery.congestion_window.should eq(2400)
  end

  describe "probe timeout" do
    it "is armed from the last ack-eliciting packet, and doubles" do
      recovery = QUIC::Recovery.new
      send(recovery, 0, 0, space: QUIC::Space::Initial)
      time, space, loss = recovery.timer(at(0), false).not_nil!
      loss.should be_false
      space.should eq(QUIC::Space::Initial)
      time.should eq(at(999)) # 333 + 4 * 166.5

      recovery.on_pto
      recovery.timer(at(0), false).not_nil![0].should eq(at(1998))
    end

    it "adds max_ack_delay in the application space, once the handshake is confirmed" do
      recovery = QUIC::Recovery.new
      send(recovery, 0, 0)
      recovery.timer(at(0), false).should be_nil
      recovery.timer(at(0), true).not_nil![0].should eq(at(1024))
    end

    it "is not armed with nothing in flight, unless a client must probe" do
      recovery = QUIC::Recovery.new
      recovery.timer(at(0), true).should be_nil
      time, space, _ = recovery.timer(at(5), false, probe_idle: QUIC::Space::Handshake).not_nil!
      space.should eq(QUIC::Space::Handshake)
      time.should eq(at(1004))
    end

    it "is reset by an acknowledgement" do
      recovery = QUIC::Recovery.new
      send(recovery, 0, 0)
      send(recovery, 1, 0)
      recovery.on_pto
      recovery.on_pto
      ack(recovery, [{0, 0}], 100)
      recovery.pto_count.should eq(0)
    end

    it "stops doubling" do
      recovery = QUIC::Recovery.new
      send(recovery, 0, 0)
      100.times { recovery.on_pto }
      recovery.timer(at(0), true).not_nil![0].should eq(at(1024 * 256))
    end
  end

  it "forgets a discarded space" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0, space: QUIC::Space::Initial)
    send(recovery, 0, 0, space: QUIC::Space::Handshake)
    recovery.on_pto
    recovery.discard(QUIC::Space::Initial).size.should eq(1)
    recovery.bytes_in_flight.should eq(1200)
    recovery.pto_count.should eq(0)
    recovery.timer(at(0), false).not_nil![1].should eq(QUIC::Space::Handshake)
  end

  it "gives the oldest packets to probe with" do
    recovery = QUIC::Recovery.new
    send(recovery, 0, 0, ack_eliciting: false)
    send(recovery, 1, 0)
    send(recovery, 2, 0)
    send(recovery, 3, 0)
    recovery.oldest_unacked(QUIC::Space::Application, 2).map(&.number).should eq([1, 2])
  end
end

describe QUIC::AckTracker do
  it "acknowledges at once without a delay" do
    tracker = QUIC::AckTracker.new
    tracker.received(0_u64, true, at(0), nil)
    tracker.due?(at(0)).should be_true
    tracker.frame(at(0)).not_nil!.ranges.should eq([{0_u64, 0_u64}])
  end

  it "waits for a second packet, or the delay" do
    tracker = QUIC::AckTracker.new
    tracker.received(0_u64, true, at(0), 25.milliseconds)
    tracker.due?(at(24)).should be_false
    tracker.due?(at(25)).should be_true
    tracker.received(1_u64, true, at(5), 25.milliseconds)
    tracker.due?(at(5)).should be_true
    tracker.sent
    tracker.due?(at(100)).should be_false
  end

  it "does not ask for an acknowledgement of packets that elicit none" do
    tracker = QUIC::AckTracker.new
    tracker.received(0_u64, false, at(0), nil)
    tracker.deadline.should be_nil
    tracker.any?.should be_true
  end

  it "acknowledges at once what arrives out of order" do
    tracker = QUIC::AckTracker.new
    tracker.received(0_u64, true, at(0), 25.milliseconds)
    tracker.sent
    tracker.received(2_u64, true, at(1), 25.milliseconds)
    tracker.due?(at(1)).should be_true
    tracker.frame(at(1)).not_nil!.ranges.should eq([{2_u64, 2_u64}, {0_u64, 0_u64}])
  end

  it "reports how long the largest packet waited" do
    tracker = QUIC::AckTracker.new
    tracker.received(5_u64, true, at(0), 25.milliseconds)
    tracker.received(3_u64, true, at(10), 25.milliseconds)
    tracker.frame(at(16)).not_nil!.delay.should eq(16_000 >> 3)
  end

  it "knows duplicates" do
    tracker = QUIC::AckTracker.new
    tracker.received(3_u64, true, at(0), nil)
    tracker.duplicate?(3_u64).should be_true
    tracker.duplicate?(2_u64).should be_false
    tracker.duplicate?(4_u64).should be_false
  end

  it "keeps a bounded number of ranges and treats what it forgot as received" do
    tracker = QUIC::AckTracker.new
    100.times { |i| tracker.received((i * 2).to_u64, true, at(i), nil) }
    frame = tracker.frame(at(100)).not_nil!
    frame.ranges.size.should eq(QUIC::AckTracker::MAX_RANGES)
    frame.largest.should eq(198)
    tracker.duplicate?(1_u64).should be_true
    tracker.duplicate?(197_u64).should be_false
  end

  it "stops reporting what the peer knows was acknowledged" do
    tracker = QUIC::AckTracker.new
    10.times { |i| tracker.received(i.to_u64, true, at(i), nil) }
    tracker.acknowledged(8_u64)
    tracker.frame(at(20)).not_nil!.ranges.should eq([{8_u64, 9_u64}])
    tracker.duplicate?(3_u64).should be_true
  end
end
