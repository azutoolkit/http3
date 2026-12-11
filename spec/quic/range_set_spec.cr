require "../spec_helper"

private def set(*ranges) : QUIC::RangeSet
  set = QUIC::RangeSet.new
  ranges.each { |range| set.add(range[0].to_u64, range[1].to_u64) }
  set
end

private def list(set) : Array({Int32, Int32})
  set.ranges.map { |range| {range.first.to_i, range.stop.to_i} }
end

describe QUIC::RangeSet do
  it "keeps ranges sorted and merged" do
    list(set({10, 20}, {0, 5}, {30, 40})).should eq([{0, 5}, {10, 20}, {30, 40}])
    list(set({0, 5}, {5, 10})).should eq([{0, 10}])
    list(set({0, 5}, {10, 15}, {4, 11})).should eq([{0, 15}])
    list(set({0, 5}, {10, 15}, {20, 25}, {3, 22})).should eq([{0, 25}])
    list(set({10, 20}, {12, 15})).should eq([{10, 20}])
    list(set({10, 20}, {5, 5})).should eq([{10, 20}])
  end

  it "tells whether an addition was new" do
    ranges = set({10, 20})
    ranges.add(12_u64, 18_u64).should be_false
    ranges.add(10_u64, 20_u64).should be_false
    ranges.add(15_u64, 25_u64).should be_true
    ranges.add(0_u64, 1_u64).should be_true
  end

  it "answers membership" do
    ranges = set({10, 20}, {30, 40})
    ranges.includes?(10_u64).should be_true
    ranges.includes?(19_u64).should be_true
    ranges.includes?(20_u64).should be_false
    ranges.includes?(9_u64).should be_false
    ranges.includes?(45_u64).should be_false
    ranges.covers?(12_u64, 20_u64).should be_true
    ranges.covers?(12_u64, 21_u64).should be_false
    ranges.covers?(15_u64, 35_u64).should be_false
  end

  it "removes" do
    ranges = set({0, 10}, {20, 30}, {40, 50})
    ranges.remove(5_u64, 25_u64)
    list(ranges).should eq([{0, 5}, {25, 30}, {40, 50}])
    ranges.remove(26_u64, 28_u64)
    list(ranges).should eq([{0, 5}, {25, 26}, {28, 30}, {40, 50}])
    ranges.remove_below(29_u64)
    list(ranges).should eq([{29, 30}, {40, 50}])
    ranges.remove(0_u64, 100_u64)
    ranges.empty?.should be_true
  end

  it "keeps the highest ranges" do
    ranges = set({0, 1}, {2, 3}, {4, 5}, {6, 7})
    ranges.keep_last(2)
    list(ranges).should eq([{4, 5}, {6, 7}])
  end

  it "agrees with a plain set under random operations" do
    random = Random.new(1)
    200.times do
      ranges = QUIC::RangeSet.new
      model = Set(UInt64).new
      50.times do
        first = random.rand(100_u64)
        stop = first + random.rand(20_u64)
        if random.rand(3) == 0
          ranges.remove(first, stop)
          (first...stop).each { |i| model.delete(i) }
        else
          expected = (first...stop).any? { |i| !model.includes?(i) }
          ranges.add(first, stop).should eq(expected)
          (first...stop).each { |i| model << i }
        end
      end
      (0_u64..130_u64).each { |i| ranges.includes?(i).should eq(model.includes?(i)) }
      ranges.ranges.each_cons_pair { |a, b| a.stop.should be < b.first }
      ranges.ranges.each { |range| range.first.should be < range.stop }
    end
  end
end
